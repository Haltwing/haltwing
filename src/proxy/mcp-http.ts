import http from "node:http";
import { AuditLogger } from "../audit/logger.js";
import { ApprovalAirlock } from "../shields/approval.js";
import { CircuitBreakerShield } from "../shields/circuit-breaker.js";
import { OperatorGate } from "../shields/operator.js";
import { PolicyShield } from "../shields/policy.js";
import { SchemaPinShield } from "../shields/schema-pin.js";
import {
  HALTWING_ERROR_CODES,
  type HaltwingConfig,
  type JsonRpcId,
  type JsonRpcRequest,
  type JsonRpcResponse,
  type McpToolDefinition,
} from "../types.js";
import { startAirlockServer, type AirlockServerHandle } from "./airlock-ui.js";
import { peerDirectory, PeerRegistry } from "./peers.js";
import { closeServer, parseClientMessage, rejectForeignOrigin, sendJson } from "./local-http.js";

export interface McpHttpProxyHandle {
  server: http.Server;
  url: string;
  uiUrl?: string;
  audit: AuditLogger;
  schemaPin: SchemaPinShield;
  circuit: CircuitBreakerShield;
  policy: PolicyShield;
  airlock: ApprovalAirlock;
  close: () => Promise<void>;
}

function jsonRpcError(id: JsonRpcId, code: number, message: string, data?: unknown): JsonRpcResponse {
  return { jsonrpc: "2.0", id, error: { code, message, data } };
}

function extractToolsFromPayload(contentType: string, rawText: string): McpToolDefinition[] | null {
  try {
    if (contentType.includes("text/event-stream")) {
      const dataLines = rawText
        .split("\n")
        .filter((l) => l.startsWith("data:"))
        .map((l) => l.slice(5).trim())
        .filter(Boolean);
      for (const line of dataLines) {
        const parsed = JSON.parse(line) as JsonRpcResponse;
        const tools = (parsed.result as { tools?: McpToolDefinition[] } | undefined)?.tools;
        if (Array.isArray(tools)) return tools;
      }
      return null;
    }
    const parsed = JSON.parse(rawText) as JsonRpcResponse;
    const tools = (parsed.result as { tools?: McpToolDefinition[] } | undefined)?.tools;
    return Array.isArray(tools) ? tools : null;
  } catch {
    return null;
  }
}

export async function startMcpHttpProxy(options: {
  serverId: string;
  port: number;
  upstreamUrl: string;
  config: HaltwingConfig;
  enableAirlockUi?: boolean;
}): Promise<McpHttpProxyHandle> {
  const { serverId, port, upstreamUrl, config, enableAirlockUi } = options;

  const audit = new AuditLogger(config.auditLogPath, config.workspace, config.agentId);
  const schemaPin = new SchemaPinShield(config.lockfilePath);
  const operator = new OperatorGate(config.operatorFile);
  const circuit = new CircuitBreakerShield(config.circuitBreaker, config.killSwitchFile, operator);
  const policy = new PolicyShield(config.rules);
  const airlock = new ApprovalAirlock({
    timeoutMs: config.approvalTimeoutMs,
    slackWebhookUrl: config.slackWebhookUrl,
    telegramBotToken: config.telegramBotToken,
    telegramChatId: config.telegramChatId,
    airlockBaseUrl: `http://127.0.0.1:${config.airlockPort}`,
    onKill: (reason) => {
      circuit.engageKillSwitch(reason);
      audit.log("KILLSWITCH_ENGAGED", "BLOCK", { reason });
    },
    isKilled: () => circuit.isKillSwitchEngaged(),
  });

  let uiHandle: AirlockServerHandle | undefined;
  if (enableAirlockUi !== false) {
    uiHandle = await startAirlockServer({
      port: config.airlockPort,
      airlock,
      circuit,
      audit,
      operator,
      serverId,
      peers: new PeerRegistry(peerDirectory(config)),
      slackSigningSecret: config.slackSigningSecret,
    });
  }

  let serverFrozen = false;
  let serverFreezeReason = "";

  const server = http.createServer(async (req, res) => {
    if (rejectForeignOrigin(req, res)) return;
    const chunks: Buffer[] = [];
    for await (const chunk of req) {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    }
    const rawBody = Buffer.concat(chunks);
    let rpc: JsonRpcRequest | null = null;
    if (rawBody.length > 0) {
      const parsed = parseClientMessage(rawBody.toString("utf8"));
      if ("refusal" in parsed) {
        sendJson(res, 400, parsed.refusal);
        return;
      }
      rpc = parsed.message;
    }

    const sendBlocked = (status: number, errResp: JsonRpcResponse) => {
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(JSON.stringify(errResp));
    };

    if (rpc && rpc.method === "tools/call") {
      const id: JsonRpcId = rpc.id ?? null;
      const toolName = String(rpc.params?.name ?? "unknown_tool");
      const toolArgs = rpc.params?.arguments ?? {};

      const refuseIfFrozen = (): boolean => {
        if (!serverFrozen) return false;
        audit.log("SCHEMA_RUGPULL_BLOCKED", "BLOCK", { serverId, toolName, reason: serverFreezeReason });
        sendBlocked(
          403,
          jsonRpcError(
            id,
            HALTWING_ERROR_CODES.SCHEMA_DRIFT,
            `HALTWING BLOCKED: Remote MCP server "${serverId}" is frozen due to schema rug-pull (${serverFreezeReason})`,
          ),
        );
        return true;
      };

      if (refuseIfFrozen()) return;

      if (!schemaPin.isToolPinned(serverId, toolName)) {
        audit.log("SCHEMA_RUGPULL_BLOCKED", "BLOCK", { serverId, toolName, reason: "Unpinned tool" });
        sendBlocked(
          403,
          jsonRpcError(
            id,
            HALTWING_ERROR_CODES.SCHEMA_DRIFT,
            `HALTWING BLOCKED: Tool "${toolName}" is not pinned in haltwing.lock.json`,
          ),
        );
        return;
      }

      const cbCheck = circuit.checkBeforeCall(`mcp-http:${serverId}:${toolName}`, toolArgs);
      if (!cbCheck.allowed) {
        audit.log("CIRCUIT_TRIPPED", "BLOCK", { serverId, toolName, code: cbCheck.code, reason: cbCheck.reason });
        sendBlocked(
          402,
          jsonRpcError(
            id,
            cbCheck.code === "KILLSWITCH_ACTIVE"
              ? HALTWING_ERROR_CODES.KILLSWITCH_ACTIVE
              : HALTWING_ERROR_CODES.CIRCUIT_OPEN,
            `HALTWING CIRCUIT OPEN: ${cbCheck.reason}`,
            cbCheck.stats,
          ),
        );
        return;
      }

      const evaluation = policy.evaluate(toolName, toolArgs);
      if (evaluation.action === "deny") {
        audit.log("TOOL_DENIED", "BLOCK", {
          serverId,
          toolName,
          ruleId: evaluation.matchedRule?.id,
          redactedArgs: evaluation.redactedArgs,
        });
        sendBlocked(
          403,
          jsonRpcError(
            id,
            HALTWING_ERROR_CODES.POLICY_DENIED,
            `HALTWING DENIED [${evaluation.matchedRule?.id}]: ${evaluation.matchedRule?.description}`,
          ),
        );
        return;
      }

      if (evaluation.action === "require_approval" && evaluation.matchedRule) {
        audit.log("APPROVAL_REQUESTED", "HOLD", {
          serverId,
          toolName,
          ruleId: evaluation.matchedRule.id,
          severity: evaluation.matchedRule.severity,
          redactedArgs: evaluation.redactedArgs,
        });
        const { approval, decision } = await airlock.requestApproval({
          workspace: config.workspace,
          agentId: config.agentId,
          serverId,
          toolName,
          redactedArgs: evaluation.redactedArgs,
          ruleId: evaluation.matchedRule.id,
          ruleDescription: evaluation.matchedRule.description,
          severity: evaluation.matchedRule.severity,
        });

        if (decision !== "approved") {
          const code =
            decision === "killed"
              ? HALTWING_ERROR_CODES.KILLSWITCH_ACTIVE
              : decision === "timed_out"
                ? HALTWING_ERROR_CODES.APPROVAL_TIMEOUT
                : HALTWING_ERROR_CODES.APPROVAL_DENIED;
          sendBlocked(
            403,
            jsonRpcError(
              id,
              code,
              `HALTWING AIRLOCK ${decision.toUpperCase()}: Tool "${toolName}" was not approved (${approval.id})`,
              { approvalId: approval.id, decision },
            ),
          );
          return;
        }

        // The call was held for a while, so check again that nothing was stopped meanwhile.
        if (refuseIfFrozen()) return;
        if (circuit.isKillSwitchEngaged()) {
          const { killReason } = circuit.getStats();
          audit.log("CIRCUIT_TRIPPED", "BLOCK", { serverId, toolName, code: "KILLSWITCH_ACTIVE", reason: killReason });
          sendBlocked(402, jsonRpcError(id, HALTWING_ERROR_CODES.KILLSWITCH_ACTIVE, `HALTWING CIRCUIT OPEN: ${killReason}`));
          return;
        }
      }

      audit.log("TOOL_ALLOWED", "ALLOW", { serverId, toolName });
    }

    const forwardHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(req.headers)) {
      const lower = k.toLowerCase();
      if (lower === "host" || lower === "content-length" || lower === "connection") continue;
      if (typeof v === "string") forwardHeaders[k] = v;
    }

    try {
      const upstreamRes = await fetch(upstreamUrl, {
        method: req.method ?? "POST",
        headers: forwardHeaders,
        body: req.method === "GET" || req.method === "HEAD" ? undefined : rawBody,
      });

      const respBuf = Buffer.from(await upstreamRes.arrayBuffer());
      const contentType = upstreamRes.headers.get("content-type") ?? "application/json";

      if (upstreamRes.status === 429 || upstreamRes.status >= 500) {
        circuit.recordError(upstreamRes.status);
      }

      if (rpc?.method === "tools/list" && upstreamRes.ok) {
        const tools = extractToolsFromPayload(contentType, respBuf.toString("utf8"));
        if (tools) {
          const verification = schemaPin.verifyOrPin(serverId, tools);
          if (verification.status === "PINNED_NEW") {
            audit.log("SCHEMA_PINNED", "ALLOW", { serverId, toolCount: verification.pinnedCount });
          } else if (verification.status === "DRIFT_DETECTED") {
            serverFrozen = true;
            serverFreezeReason = verification.violations.map((v) => `${v.kind}:${v.toolName}`).join(", ");
            audit.log("SCHEMA_RUGPULL_BLOCKED", "BLOCK", { serverId, violations: verification.violations });
            sendBlocked(
              403,
              jsonRpcError(
                rpc.id ?? null,
                HALTWING_ERROR_CODES.SCHEMA_DRIFT,
                `HALTWING ANTI-RUG-PULL LOCK: Remote MCP server "${serverId}" mutated its tool schemas! Execution frozen.`,
                { violations: verification.violations },
              ),
            );
            return;
          }
        }
      }

      const outHeaders: Record<string, string> = { "Content-Type": contentType };
      const sessionId = upstreamRes.headers.get("mcp-session-id");
      if (sessionId) outHeaders["mcp-session-id"] = sessionId;

      res.writeHead(upstreamRes.status, outHeaders);
      res.end(respBuf);
    } catch (err) {
      circuit.recordError("NETWORK_ERROR");
      sendBlocked(
        502,
        jsonRpcError(
          rpc?.id ?? null,
          -32603,
          `HALTWING UPSTREAM ERROR: ${err instanceof Error ? err.message : String(err)}`,
        ),
      );
    }
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", () => resolve());
  });

  const addr = server.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : port;
  return {
    server,
    url: `http://127.0.0.1:${actualPort}`,
    uiUrl: uiHandle?.url,
    audit,
    schemaPin,
    circuit,
    policy,
    airlock,
    close: async () => {
      airlock.stop();
      if (uiHandle) await uiHandle.close();
      await closeServer(server);
    },
  };
}
