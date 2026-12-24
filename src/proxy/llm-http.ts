import http from "node:http";
import { AuditLogger } from "../audit/logger.js";
import { CircuitBreakerShield, estimateLlmCostUsd } from "../shields/circuit-breaker.js";
import { ApprovalAirlock } from "../shields/approval.js";
import type { HaltwingConfig } from "../types.js";
import { OperatorGate } from "../shields/operator.js";
import { startAirlockServer, type AirlockServerHandle } from "./airlock-ui.js";
import { peerDirectory, PeerRegistry } from "./peers.js";
import { closeServer, rejectForeignOrigin } from "./local-http.js";

export interface LlmProxyHandle {
  server: http.Server;
  url: string;
  uiUrl?: string;
  circuit: CircuitBreakerShield;
  audit: AuditLogger;
  close: () => Promise<void>;
}

export async function startLlmHttpProxy(options: {
  port: number;
  upstreamBaseUrl: string;
  config: HaltwingConfig;
  /** Serve the Airlock API too, so the console can show spend and stop this proxy. */
  enableAirlockUi?: boolean;
}): Promise<LlmProxyHandle> {
  const { port, upstreamBaseUrl, config, enableAirlockUi } = options;
  const normalizedUpstream = upstreamBaseUrl.replace(/\/+$/, "");
  const operator = new OperatorGate(config.operatorFile);
  const circuit = new CircuitBreakerShield(config.circuitBreaker, config.killSwitchFile, operator);
  const audit = new AuditLogger(config.auditLogPath, config.workspace, config.agentId);

  const server = http.createServer(async (req, res) => {
    if (rejectForeignOrigin(req, res)) return;
    const chunks: Buffer[] = [];
    for await (const chunk of req) {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    }
    const rawBody = Buffer.concat(chunks);
    let parsedBody: Record<string, unknown> = {};
    try {
      if (rawBody.length > 0) {
        parsedBody = JSON.parse(rawBody.toString("utf8")) as Record<string, unknown>;
      }
    } catch {
      // Non-JSON body
    }

    const model = typeof parsedBody.model === "string" ? parsedBody.model : "unknown-model";
    const roughInputTokens = Math.ceil(rawBody.length / 4);
    const projectedCost = estimateLlmCostUsd(model, roughInputTokens, 256);

    const check = circuit.checkBeforeCall(`llm:${req.url ?? "/"}`, parsedBody, projectedCost);
    if (!check.allowed) {
      audit.log("LLM_REQUEST_BLOCKED", "BLOCK", {
        path: req.url,
        model,
        code: check.code,
        reason: check.reason,
        stats: check.stats,
      });
      res.writeHead(402, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          error: {
            type: "haltwing_circuit_open",
            code: check.code,
            message: `HALTWING BLOCKED: ${check.reason}`,
            stats: check.stats,
          },
        }),
      );
      return;
    }

    const targetUrl = `${normalizedUpstream}${req.url ?? "/"}`;
    const forwardHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(req.headers)) {
      const lower = k.toLowerCase();
      if (lower === "host" || lower === "content-length" || lower === "connection") continue;
      if (typeof v === "string") forwardHeaders[k] = v;
    }

    try {
      const upstreamRes = await fetch(targetUrl, {
        method: req.method ?? "POST",
        headers: forwardHeaders,
        body: req.method === "GET" || req.method === "HEAD" ? undefined : rawBody,
      });

      const respBuf = Buffer.from(await upstreamRes.arrayBuffer());

      if (upstreamRes.status === 429 || upstreamRes.status >= 500) {
        const tripped = circuit.recordError(upstreamRes.status);
        audit.log(
          tripped ? "CIRCUIT_TRIPPED" : "LLM_REQUEST_ALLOWED",
          tripped ? "BLOCK" : "ALLOW",
          {
            path: req.url,
            model,
            upstreamStatus: upstreamRes.status,
            tripped,
          },
        );
      } else {
        // Extract actual token usage (OpenAI or Anthropic format)
        try {
          const json = JSON.parse(respBuf.toString("utf8")) as {
            model?: string;
            usage?: {
              prompt_tokens?: number;
              completion_tokens?: number;
              input_tokens?: number;
              output_tokens?: number;
            };
          };
          const inTok = json.usage?.prompt_tokens ?? json.usage?.input_tokens ?? roughInputTokens;
          const outTok = json.usage?.completion_tokens ?? json.usage?.output_tokens ?? 0;
          const actualCost = estimateLlmCostUsd(json.model ?? model, inTok, outTok);
          circuit.recordSpend(actualCost);
          audit.log("LLM_REQUEST_ALLOWED", "ALLOW", {
            path: req.url,
            model: json.model ?? model,
            inputTokens: inTok,
            outputTokens: outTok,
            costUsd: Number(actualCost.toFixed(6)),
          });
        } catch {
          // Streamed or non-JSON response: there is no usage to read, so book the estimate.
          circuit.recordSpend(projectedCost);
          audit.log("LLM_REQUEST_ALLOWED", "ALLOW", {
            path: req.url,
            model,
            costUsd: Number(projectedCost.toFixed(6)),
            estimated: true,
          });
        }
      }

      const contentType = upstreamRes.headers.get("content-type") ?? "application/json";
      res.writeHead(upstreamRes.status, { "Content-Type": contentType });
      res.end(respBuf);
    } catch (err) {
      circuit.recordError("NETWORK_ERROR");
      res.writeHead(502, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          error: {
            type: "haltwing_upstream_error",
            message: err instanceof Error ? err.message : String(err),
          },
        }),
      );
    }
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", () => resolve());
  });

  let uiHandle: AirlockServerHandle | undefined;
  if (enableAirlockUi) {
    // LLM requests are never held, so this Airlock only serves stats and the kill switch.
    const airlock = new ApprovalAirlock({ timeoutMs: config.approvalTimeoutMs, airlockBaseUrl: "", onKill: () => {} });
    uiHandle = await startAirlockServer({
      port: config.airlockPort, airlock, circuit, audit, operator, serverId: "llm-proxy",
      peers: new PeerRegistry(peerDirectory(config)),
    });
  }

  const addr = server.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : port;
  return {
    server,
    url: `http://127.0.0.1:${actualPort}`,
    uiUrl: uiHandle?.url,
    circuit,
    audit,
    close: async () => {
      if (uiHandle) await uiHandle.close();
      await closeServer(server);
    },
  };
}
