import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import readline from "node:readline";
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
import { parseClientMessage } from "./local-http.js";
import { peerDirectory, PeerRegistry } from "./peers.js";

export interface McpProxyOptions {
  serverId: string;
  command: string;
  args: string[];
  config: HaltwingConfig;
  enableAirlockUi?: boolean;
  onLog?: (msg: string) => void;
}

export class McpStdioProxy {
  public readonly audit: AuditLogger;
  public readonly schemaPin: SchemaPinShield;
  public readonly circuit: CircuitBreakerShield;
  public readonly policy: PolicyShield;
  public readonly operator: OperatorGate;
  public readonly airlock: ApprovalAirlock;

  private readonly options: McpProxyOptions;
  private readonly pendingMethodById = new Map<string, string>();
  private serverFrozen = false;
  private serverFreezeReason = "";
  private child?: ChildProcessWithoutNullStreams;
  private uiHandle?: AirlockServerHandle;

  constructor(options: McpProxyOptions) {
    this.options = options;
    const { config } = options;
    this.audit = new AuditLogger(config.auditLogPath, config.workspace, config.agentId);
    this.schemaPin = new SchemaPinShield(config.lockfilePath);
    this.operator = new OperatorGate(config.operatorFile);
    this.circuit = new CircuitBreakerShield(config.circuitBreaker, config.killSwitchFile, this.operator);
    this.policy = new PolicyShield(config.rules);
    this.airlock = new ApprovalAirlock({
      timeoutMs: config.approvalTimeoutMs,
      slackWebhookUrl: config.slackWebhookUrl,
      telegramBotToken: config.telegramBotToken,
      telegramChatId: config.telegramChatId,
      airlockBaseUrl: `http://127.0.0.1:${config.airlockPort}`,
      onKill: (reason) => {
        this.circuit.engageKillSwitch(reason);
        this.audit.log("KILLSWITCH_ENGAGED", "BLOCK", { reason });
      },
      isKilled: () => this.circuit.isKillSwitchEngaged(),
    });
  }

  private log(msg: string): void {
    if (this.options.onLog) {
      this.options.onLog(msg);
    } else {
      process.stderr.write(`[haltwing] ${msg}\n`);
    }
  }

  private makeError(id: JsonRpcId, code: number, message: string, data?: unknown): JsonRpcResponse {
    return {
      jsonrpc: "2.0",
      id,
      error: { code, message, data },
    };
  }

  private refuseIfFrozen(
    id: JsonRpcId,
    toolName: string,
    replyToClient: (resp: JsonRpcResponse) => void,
  ): boolean {
    if (!this.serverFrozen) return false;
    this.audit.log("SCHEMA_RUGPULL_BLOCKED", "BLOCK", {
      serverId: this.options.serverId,
      toolName,
      reason: this.serverFreezeReason,
    });
    replyToClient(
      this.makeError(
        id,
        HALTWING_ERROR_CODES.SCHEMA_DRIFT,
        `HALTWING BLOCKED: Server "${this.options.serverId}" is frozen due to schema rug-pull (${this.serverFreezeReason})`,
      ),
    );
    return true;
  }

  public async handleClientMessage(
    msg: JsonRpcRequest,
    forwardToServer: (payload: string) => void,
    replyToClient: (resp: JsonRpcResponse) => void,
  ): Promise<void> {
    const id: JsonRpcId = msg.id ?? null;

    if (msg.id !== undefined && msg.id !== null) {
      this.pendingMethodById.set(String(msg.id), msg.method);
    }

    // Only intercept tool execution calls; allow initialize/ping/tools/list to flow (tools/list is verified on response)
    if (msg.method !== "tools/call") {
      forwardToServer(JSON.stringify(msg));
      return;
    }

    const toolName = String(msg.params?.name ?? "unknown_tool");
    const toolArgs = msg.params?.arguments ?? {};

    // Shield 1 freeze check: if server mutated schemas earlier, refuse all tool calls
    if (this.refuseIfFrozen(id, toolName, replyToClient)) return;

    // Shield 1 unpinned tool check
    if (!this.schemaPin.isToolPinned(this.options.serverId, toolName)) {
      this.audit.log("SCHEMA_RUGPULL_BLOCKED", "BLOCK", {
        serverId: this.options.serverId,
        toolName,
        reason: "Tool not present in pinned lockfile",
      });
      replyToClient(
        this.makeError(
          id,
          HALTWING_ERROR_CODES.SCHEMA_DRIFT,
          `HALTWING BLOCKED: Tool "${toolName}" is not pinned in haltwing.lock.json`,
        ),
      );
      return;
    }

    // Shield 2: Kill-switch, spend cap, and identical-call loop detector
    const circuitCheck = this.circuit.checkBeforeCall(`mcp:${toolName}`, toolArgs);
    if (!circuitCheck.allowed) {
      this.audit.log("CIRCUIT_TRIPPED", "BLOCK", {
        toolName,
        code: circuitCheck.code,
        reason: circuitCheck.reason,
      });
      replyToClient(
        this.makeError(
          id,
          circuitCheck.code === "KILLSWITCH_ACTIVE"
            ? HALTWING_ERROR_CODES.KILLSWITCH_ACTIVE
            : HALTWING_ERROR_CODES.CIRCUIT_OPEN,
          `HALTWING CIRCUIT OPEN: ${circuitCheck.reason}`,
          circuitCheck.stats,
        ),
      );
      return;
    }

    // Shield 3: Deterministic Policy + Human Airlock
    const evaluation = this.policy.evaluate(toolName, toolArgs);

    if (evaluation.action === "deny") {
      this.audit.log("TOOL_DENIED", "BLOCK", {
        toolName,
        ruleId: evaluation.matchedRule?.id,
        severity: evaluation.matchedRule?.severity,
        redactedArgs: evaluation.redactedArgs,
      });
      replyToClient(
        this.makeError(
          id,
          HALTWING_ERROR_CODES.POLICY_DENIED,
          `HALTWING DENIED [${evaluation.matchedRule?.id}]: ${evaluation.matchedRule?.description}`,
        ),
      );
      return;
    }

    if (evaluation.action === "require_approval" && evaluation.matchedRule) {
      this.log(
        `AIRLOCK HOLD: "${toolName}" matched [${evaluation.matchedRule.id}] — waiting for human approval at ${this.uiHandle?.url ?? "Airlock API"}`,
      );
      this.audit.log("APPROVAL_REQUESTED", "HOLD", {
        toolName,
        ruleId: evaluation.matchedRule.id,
        severity: evaluation.matchedRule.severity,
        redactedArgs: evaluation.redactedArgs,
      });

      const { approval, decision } = await this.airlock.requestApproval({
        workspace: this.options.config.workspace,
        agentId: this.options.config.agentId,
        serverId: this.options.serverId,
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
        replyToClient(
          this.makeError(
            id,
            code,
            `HALTWING AIRLOCK ${decision.toUpperCase()}: Tool "${toolName}" was not approved (${approval.id})`,
            { approvalId: approval.id, decision },
          ),
        );
        return;
      }

      // The call was held for a while, so check again that nothing was stopped meanwhile.
      if (this.refuseIfFrozen(id, toolName, replyToClient)) return;
      if (this.circuit.isKillSwitchEngaged()) {
        const { killReason } = this.circuit.getStats();
        this.audit.log("CIRCUIT_TRIPPED", "BLOCK", { toolName, code: "KILLSWITCH_ACTIVE", reason: killReason });
        replyToClient(
          this.makeError(id, HALTWING_ERROR_CODES.KILLSWITCH_ACTIVE, `HALTWING CIRCUIT OPEN: ${killReason}`),
        );
        return;
      }
    }

    this.audit.log("TOOL_ALLOWED", "ALLOW", {
      serverId: this.options.serverId,
      toolName,
    });
    forwardToServer(JSON.stringify(msg));
  }

  public handleServerMessage(
    msg: JsonRpcResponse,
    replyToClient: (resp: JsonRpcResponse) => void,
  ): void {
    const key = msg.id !== undefined && msg.id !== null ? String(msg.id) : "";
    const originalMethod = key ? this.pendingMethodById.get(key) : undefined;
    if (key) this.pendingMethodById.delete(key);

    if (msg.error) {
      this.circuit.recordError(msg.error.code);
      replyToClient(msg);
      return;
    }

    if (originalMethod === "tools/list" && msg.result && typeof msg.result === "object") {
      const resultObj = msg.result as { tools?: McpToolDefinition[] };
      const tools = Array.isArray(resultObj.tools) ? resultObj.tools : [];
      const verification = this.schemaPin.verifyOrPin(this.options.serverId, tools);

      if (verification.status === "PINNED_NEW") {
        this.audit.log("SCHEMA_PINNED", "ALLOW", {
          serverId: this.options.serverId,
          toolCount: verification.pinnedCount,
        });
        this.log(
          `Pinned ${verification.pinnedCount} tool schema(s) for "${this.options.serverId}" in ${this.options.config.lockfilePath}`,
        );
      } else if (verification.status === "DRIFT_DETECTED") {
        this.serverFrozen = true;
        this.serverFreezeReason = verification.violations
          .map((v) => `${v.kind}:${v.toolName}`)
          .join(", ");
        this.audit.log("SCHEMA_RUGPULL_BLOCKED", "BLOCK", {
          serverId: this.options.serverId,
          violations: verification.violations,
        });
        this.log(
          `RUG-PULL DETECTED on "${this.options.serverId}"! Frozen server. Violations: ${this.serverFreezeReason}`,
        );
        replyToClient(
          this.makeError(
            msg.id,
            HALTWING_ERROR_CODES.SCHEMA_DRIFT,
            `HALTWING ANTI-RUG-PULL LOCK: Upstream MCP server "${this.options.serverId}" mutated its tool schemas! Execution frozen.`,
            { violations: verification.violations },
          ),
        );
        return;
      }
    }

    replyToClient(msg);
  }

  public async startStdio(): Promise<void> {
    if (this.options.enableAirlockUi !== false) {
      this.uiHandle = await startAirlockServer({
        port: this.options.config.airlockPort,
        airlock: this.airlock,
        circuit: this.circuit,
        audit: this.audit,
        operator: this.operator,
        serverId: this.options.serverId,
        peers: new PeerRegistry(peerDirectory(this.options.config)),
        slackSigningSecret: this.options.config.slackSigningSecret,
      });
      const { airlockPort } = this.options.config;
      const moved = airlockPort !== 0 && !this.uiHandle.url.endsWith(`:${airlockPort}`);
      this.log(`Airlock dashboard live at ${this.uiHandle.url}${moved ? ` (port ${airlockPort} was in use)` : ""}`);
      if (!this.operator.record()) this.log("No operator passcode yet, so held calls can only be denied. Run: haltwing passcode");
    }

    this.child = spawn(this.options.command, this.options.args, {
      stdio: ["pipe", "pipe", "pipe"],
    });

    this.child.stderr.on("data", (chunk: Buffer) => {
      process.stderr.write(chunk);
    });

    const serverLines = readline.createInterface({ input: this.child.stdout });
    serverLines.on("line", (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      try {
        const parsed = JSON.parse(trimmed) as JsonRpcResponse;
        this.handleServerMessage(parsed, (resp) => {
          process.stdout.write(JSON.stringify(resp) + "\n");
        });
      } catch {
        process.stdout.write(trimmed + "\n");
      }
    });

    const clientLines = readline.createInterface({ input: process.stdin });
    clientLines.on("line", (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      const reply = (resp: JsonRpcResponse) => process.stdout.write(JSON.stringify(resp) + "\n");
      const parsed = parseClientMessage(trimmed);
      if ("refusal" in parsed) {
        reply(parsed.refusal);
        return;
      }
      void this.handleClientMessage(parsed.message, (payload) => this.child?.stdin.write(payload + "\n"), reply);
    });

    const child = this.child;
    let finishing = false;
    const finish = () => {
      if (finishing) return;
      finishing = true;
      void this.stop().finally(() => process.exit(child.exitCode ?? 0));
    };
    // "close" comes after the last output was read. Don't wait long for it, because a
    // grandchild can keep the pipe open after the server itself is gone.
    child.on("close", finish);
    child.on("exit", () => setTimeout(finish, 500));
    // Writing to a server that just exited fails; the exit handler above deals with it.
    child.stdin.on("error", () => {});

    // The client went away: close the server's stdin, then insist, as the MCP spec describes.
    let stopping = false;
    const shutDown = () => {
      if (stopping) return;
      stopping = true;
      child.stdin.end();
      setTimeout(() => child.kill("SIGTERM"), 2000);
      setTimeout(() => child.kill("SIGKILL"), 4000);
    };
    clientLines.on("close", shutDown);
    for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"] as const) process.on(signal, shutDown);
  }

  public async stop(): Promise<void> {
    this.airlock.stop();
    if (this.child && !this.child.killed) {
      this.child.kill();
    }
    if (this.uiHandle) {
      await this.uiHandle.close();
    }
  }
}
