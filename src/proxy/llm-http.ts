import http from "node:http";
import { AuditLogger } from "../audit/logger.js";
import { ApprovalAirlock } from "../shields/approval.js";
import { CircuitBreakerShield, estimateLlmCostUsd } from "../shields/circuit-breaker.js";
import { OperatorGate } from "../shields/operator.js";
import type { HaltwingConfig } from "../types.js";
import { SseReader } from "../util/sse.js";
import { startAirlockServer, type AirlockServerHandle } from "./airlock-ui.js";
import { closeServer, listenOnPort, readRequest, rejectForeignOrigin, safely, sendJson } from "./local-http.js";
import { peerDirectory, PeerRegistry } from "./peers.js";
import { hangUpSignal, readAll, requestUpstream, write } from "./upstream.js";

export interface LlmProxyHandle {
  server: http.Server;
  url: string;
  uiUrl?: string;
  circuit: CircuitBreakerShield;
  audit: AuditLogger;
  close: () => Promise<void>;
}

/** Answer headers that no longer fit after decompressing, or that are meant for a browser. */
const DROPPED_HEADERS = /^(connection|keep-alive|transfer-encoding|content-length|content-encoding|set-cookie|access-control-.*|strict-transport-security|alt-svc)$/;

interface Usage {
  prompt_tokens?: number;
  input_tokens?: number;
  cache_creation_input_tokens?: number;
  cache_read_input_tokens?: number;
  completion_tokens?: number;
  output_tokens?: number;
}

/** Adds up the token counts in one answer, in OpenAI's or Anthropic's format, streamed or not. */
class UsageMeter {
  public model?: string;
  public inputTokens?: number;
  public outputTokens?: number;

  public read(value: unknown): void {
    type Part = { model?: unknown; usage?: Usage | null } | null | undefined;
    const top = value as (Part & { message?: Part; response?: Part }) | null;
    if (typeof top !== "object" || top === null) return;
    for (const part of [top, top.message, top.response]) {
      if (typeof part !== "object" || part === null) continue;
      if (typeof part.model === "string") this.model = part.model;
      const u = part.usage;
      if (typeof u !== "object" || u === null) continue;
      // Anthropic leaves cached input out of input_tokens. Writing to the cache costs 1.25x, reading 0.1x.
      const cached = 1.25 * num(u.cache_creation_input_tokens) + 0.1 * num(u.cache_read_input_tokens);
      const input = num(u.prompt_tokens ?? u.input_tokens) + (u.prompt_tokens === undefined ? cached : 0);
      // A stream repeats its running totals, so the largest is the final one.
      if (input > 0) this.inputTokens = Math.max(this.inputTokens ?? 0, Math.ceil(input));
      const output = u.completion_tokens ?? u.output_tokens;
      if (output !== undefined) this.outputTokens = Math.max(this.outputTokens ?? 0, num(output));
    }
  }
}

const num = (value: unknown) => (typeof value === "number" && Number.isFinite(value) && value > 0 ? value : 0);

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
  const audit = new AuditLogger(config.auditLogPath, config.workspace, config.agentId);
  const circuit = new CircuitBreakerShield(config.circuitBreaker, config.killSwitchFile, operator, (since) => audit.spendSince(since));

  const handle = async (req: http.IncomingMessage, res: http.ServerResponse): Promise<void> => {
    if (rejectForeignOrigin(req, res)) return;
    const hungUp = hangUpSignal(res);
    const rawBody = await readRequest(req, res);
    if (!rawBody) return;
    const path = req.url ?? "/";
    if (!path.startsWith("/")) return sendJson(res, 400, { error: { type: "haltwing_refused", message: "HALTWING BLOCKED: Not a path" } });

    let parsedBody: Record<string, unknown> = {};
    try {
      const value = JSON.parse(rawBody.toString("utf8")) as unknown;
      if (typeof value === "object" && value !== null) parsedBody = value as Record<string, unknown>;
    } catch {
      // Empty or non-JSON body
    }

    const model = typeof parsedBody.model === "string" ? parsedBody.model : "unknown-model";
    const roughInputTokens = Math.ceil(rawBody.length / 4);
    // Reading something, such as the list of models, costs nothing and may well be repeated.
    const isRead = req.method === "GET" || req.method === "HEAD";
    const projectedCost = isRead ? 0 : estimateLlmCostUsd(model, roughInputTokens, 256);

    // Spend that can't be written down can't be capped either.
    audit.ensureWritable();
    const check = circuit.checkBeforeCall(`llm:${path}`, parsedBody, projectedCost, !isRead);
    if (!check.allowed) {
      const { code, reason, stats } = check;
      audit.tryLog("LLM_REQUEST_BLOCKED", "BLOCK", { path, model, code, reason, stats });
      return sendJson(res, 402, { error: { type: "haltwing_circuit_open", code, message: `HALTWING BLOCKED: ${reason}`, stats } });
    }

    const release = circuit.reserve(projectedCost);
    try {
      const upstream = await requestUpstream({
        url: normalizedUpstream + path,
        method: req.method ?? "POST",
        headers: req.headers,
        body: rawBody,
        signal: hungUp,
      });
      const headers: http.OutgoingHttpHeaders = {};
      for (const [name, value] of Object.entries(upstream.headers)) if (!DROPPED_HEADERS.test(name)) headers[name] = value;
      headers["content-type"] ??= "application/json";

      if (upstream.status === 429 || upstream.status >= 500) {
        const tripped = circuit.recordError(upstream.status);
        audit.tryLog(tripped ? "CIRCUIT_TRIPPED" : "LLM_REQUEST_ALLOWED", tripped ? "BLOCK" : "ALLOW", {
          path, model, upstreamStatus: upstream.status, tripped,
        });
        const body = await readAll(upstream.body);
        res.writeHead(upstream.status, headers).end(body);
        return;
      }

      const usage = new UsageMeter();
      let streamedEvents = 0;
      try {
        if (/^text\/event-stream\b/i.test(String(headers["content-type"]))) {
          const events = new SseReader(({ data }) => {
            streamedEvents++;
            try {
              usage.read(JSON.parse(data));
            } catch {
              // "[DONE]", or a ping
            }
          });
          res.writeHead(upstream.status, headers);
          res.flushHeaders();
          for await (const chunk of upstream.body as AsyncIterable<Buffer>) {
            events.push(chunk);
            await write(res, chunk);
          }
          events.end();
          res.end();
        } else {
          const body = await readAll(upstream.body);
          try {
            usage.read(JSON.parse(body.toString("utf8")));
          } catch {
            // Not JSON: booked as an estimate below.
          }
          res.writeHead(upstream.status, headers).end(body);
        }
      } finally {
        // Booked even if the client hung up halfway, because the provider charges for it all the same.
        // Without a count, one event is about one token.
        const estimated = usage.outputTokens === undefined;
        const inputTokens = usage.inputTokens ?? roughInputTokens;
        const outputTokens = usage.outputTokens ?? Math.max(256, streamedEvents);
        const free = (isRead && estimated) || upstream.status >= 400;
        const cost = free ? 0 : estimateLlmCostUsd(usage.model ?? model, inputTokens, outputTokens);
        circuit.recordSpend(cost);
        audit.tryLog("LLM_REQUEST_ALLOWED", "ALLOW", {
          path, model: usage.model ?? model, inputTokens, outputTokens, costUsd: Number(cost.toFixed(6)), ...(estimated && { estimated }),
        });
      }
    } catch (err) {
      if (hungUp.aborted) return;
      circuit.recordError("NETWORK_ERROR");
      if (res.headersSent) return void res.destroy();
      sendJson(res, 502, { error: { type: "haltwing_upstream_error", message: err instanceof Error ? err.message : String(err) } });
    } finally {
      release();
    }
  };

  const server = http.createServer(safely(handle));
  const actualPort = await listenOnPort(server, port);

  let uiHandle: AirlockServerHandle | undefined;
  if (enableAirlockUi) {
    // LLM requests are never held, so this Airlock only serves stats, the kill switch and its peers.
    const airlock = new ApprovalAirlock({
      timeoutMs: config.approvalTimeoutMs,
      airlockBaseUrl: "",
      onKill: (reason) => {
        circuit.engageKillSwitch(reason);
        audit.tryLog("KILLSWITCH_ENGAGED", "BLOCK", { reason });
      },
      isKilled: () => circuit.isKillSwitchEngaged(),
    });
    try {
      uiHandle = await startAirlockServer({
        port: config.airlockPort, airlock, circuit, audit, operator, serverId: "llm-proxy",
        peers: new PeerRegistry(peerDirectory(config)), slackSigningSecret: config.slackSigningSecret,
      });
    } catch (err) {
      await closeServer(server);
      throw err;
    }
  }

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
