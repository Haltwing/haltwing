import { AuditLogger } from "../audit/logger.js";
import { ApprovalAirlock } from "../shields/approval.js";
import { CircuitBreakerShield, RESET_HINT } from "../shields/circuit-breaker.js";
import { explainCall, type DecisionHelp } from "../shields/explain.js";
import { killByPerson } from "../shields/kill.js";
import { OperatorGate } from "../shields/operator.js";
import { heldText, PolicyShield, type PolicyEvaluation } from "../shields/policy.js";
import { RecentCalls, type RecentCall } from "../shields/recent.js";
import { signedByTrustedProxy, userKillFile } from "../shields/running.js";
import { SchemaPinShield, type ListPage } from "../shields/schema-pin.js";
import { TouchId } from "../shields/touch-id.js";
import { TEAM_LOCK } from "../team/file.js";
import type { Team } from "../team/rules.js";
import {
  HALTWING_ERROR_CODES,
  type HaltwingConfig,
  type JsonRpcId,
  type JsonRpcRequest,
  type JsonRpcResponse,
  type McpToolDefinition,
  type PendingApproval,
  type PolicyRule,
} from "../types.js";

const INTERNAL_ERROR = -32603;

/**
 * Whether an error means that the server itself is in trouble. An unknown method or a bad argument
 * is an ordinary answer, and some clients ask for things a server doesn't have all day long.
 */
export const isServerFailure = (code: unknown) =>
  code === INTERNAL_ERROR || code === 429 || (typeof code === "number" && code >= 500 && code < 600);

export type Verdict =
  | { allowed: true }
  /** No response means the client no longer waits for one. */
  | { allowed: false; status: number; response?: JsonRpcResponse };

/** What a client asked, to make sense of the answer. */
export interface Asked {
  method: string;
  cursor?: string;
}

export const askedBy = (msg: JsonRpcRequest): Asked => ({
  method: msg.method,
  cursor: typeof msg.params?.cursor === "string" ? msg.params.cursor : undefined,
});

export function rpcError(id: JsonRpcId, code: number, message: string, data?: unknown): JsonRpcResponse {
  return { jsonrpc: "2.0", id, error: { code, message, data } };
}

const reasonOf = (err: unknown) => (err instanceof Error ? err.message : String(err));

/**
 * The three shields around one MCP server, whichever way the client reaches it. Nothing here
 * throws: a check that can't be completed counts as a refusal.
 */
export class Guard {
  public readonly audit: AuditLogger;
  public readonly schemaPin: SchemaPinShield;
  public readonly operator: OperatorGate;
  public readonly circuit: CircuitBreakerShield;
  public readonly policy: PolicyShield;
  public readonly airlock: ApprovalAirlock;
  /** Set once the server's tools changed. Lasts until the proxy restarts. */
  private frozen = "";
  /** Set while the tools could not be checked, and cleared by the next list that can be. */
  private unchecked = "";
  /** Set if the project didn't agree on the tools of its server. Lasts until the proxy restarts. */
  private closed?: string;
  private readonly recent = new RecentCalls();

  constructor(
    private readonly serverId: string,
    private readonly config: HaltwingConfig,
    private readonly log: (msg: string) => void,
    private readonly team: Team | null = null,
  ) {
    this.closed = team?.server?.closed;
    this.audit = new AuditLogger(config.auditLogPath, config.workspace, config.agentId);
    this.schemaPin = new SchemaPinShield(config.lockfilePath);
    const touchId = new TouchId(config.touchId, log);
    this.operator = new OperatorGate(config.operatorFile, touchId.wasOn, signedByTrustedProxy);
    this.circuit = new CircuitBreakerShield(
      config.circuitBreaker, config.killSwitchFile, this.operator, (since) => this.audit.spendSince(since), { alsoWatch: userKillFile() },
    );
    this.policy = new PolicyShield(config.rules, team?.rules);
    this.airlock = new ApprovalAirlock({
      timeoutMs: config.approvalTimeoutMs,
      slackWebhookUrl: config.slackWebhookUrl,
      telegramBotToken: config.telegramBotToken,
      telegramChatId: config.telegramChatId,
      airlockBaseUrl: `http://127.0.0.1:${config.airlockPort}`,
      touchId,
      onKill: (reason) => {
        killByPerson(this.circuit, reason);
        this.audit.tryLog("KILLSWITCH_ENGAGED", "BLOCK", { reason });
      },
      isKilled: () => this.circuit.isKillSwitchEngaged(),
      onPass: (until) => this.audit.tryLog("ASKING_PAUSED", "ALLOW", { serverId, until: new Date(until).toISOString() }),
      onSettled: (a) =>
        this.audit.tryLog("APPROVAL_DECIDED", a.status === "approved" ? "ALLOW" : "BLOCK", {
          approvalId: a.id,
          toolName: a.toolName,
          decision: a.status,
          decidedBy: a.decidedBy,
          ...(a.project && { project: a.project }),
          ...(a.developer && { developer: a.developer }),
        }),
    });
    this.circuit.onReset = () => this.airlock.trust.forget();
  }

  /** Too many of these pause this server for a while. The others go on. */
  public serverFailed(what: string): void {
    const { serverId } = this;
    if (!this.circuit.recordFailure(`Server "${serverId}" keeps failing`)) return;
    this.log(`"${serverId}" keeps failing (last: ${what}), so its tools are paused for a while`);
    this.audit.tryLog("CIRCUIT_TRIPPED", "BLOCK", { serverId, code: "SERVER_PAUSED", reason: `Keeps failing, last: ${what}` });
  }

  /** Decides on a `tools/call`, holding it for approval if a rule says so. */
  public async admit(msg: JsonRpcRequest, signal?: AbortSignal): Promise<Verdict> {
    const verdict = await this.decide(msg, signal);
    this.circuit.countOutcome(verdict.allowed);
    return verdict;
  }

  private async decide(msg: JsonRpcRequest, signal?: AbortSignal): Promise<Verdict> {
    try {
      return await this.check(msg, signal);
    } catch (err) {
      const reason = reasonOf(err);
      this.log(`Refused a tool call that could not be checked: ${reason}`);
      this.audit.tryLog("TOOL_DENIED", "BLOCK", { serverId: this.serverId, reason });
      return refuse(503, msg.id ?? null, INTERNAL_ERROR, `HALTWING BLOCKED: This call could not be checked safely (${reason})`);
    }
  }

  private async check(msg: JsonRpcRequest, signal?: AbortSignal): Promise<Verdict> {
    const { serverId, audit } = this;
    const id = msg.id ?? null;
    const toolName = msg.params?.name;
    if (typeof toolName !== "string") return refuse(400, id, -32602, "HALTWING BLOCKED: The tool call has no tool name");
    const toolArgs = msg.params?.arguments ?? {};

    if (this.team?.problem) {
      audit.tryLog("TOOL_DENIED", "BLOCK", { serverId, toolName, reason: `The project's team file can't be used. ${this.team.problem}` });
      return refuse(403, id, HALTWING_ERROR_CODES.POLICY_DENIED, this.team.refusal ?? "HALTWING BLOCKED: This project's team file can't be used");
    }

    const stopped = this.refuseIfStopped(id, toolName);
    if (stopped) return stopped;

    if (this.team?.server?.pins?.has(toolName) === false) {
      audit.tryLog("SCHEMA_RUGPULL_BLOCKED", "BLOCK", { serverId, toolName, reason: `Tool not in the project's ${TEAM_LOCK}` });
      return refuse(403, id, HALTWING_ERROR_CODES.SCHEMA_DRIFT, `HALTWING BLOCKED: This project hasn't agreed on the tool "${toolName}". Nothing was sent to the server. Tell the user.`);
    }

    if (!this.schemaPin.isToolPinned(serverId, toolName)) {
      audit.tryLog("SCHEMA_RUGPULL_BLOCKED", "BLOCK", { serverId, toolName, reason: "Tool not present in pinned lockfile" });
      return refuse(403, id, HALTWING_ERROR_CODES.SCHEMA_DRIFT, `HALTWING BLOCKED: Tool "${toolName}" is not pinned in haltwing.lock.json`);
    }

    // Only pinned tools get here, so an agent can't fill the list with names of its own.
    const call = this.recent.add(toolName);
    const verdict = await this.checkPinned(id, toolName, toolArgs, call, signal);
    call.went = verdict.allowed ? "let through" : "refused";
    return verdict;
  }

  private async checkPinned(id: JsonRpcId, toolName: string, toolArgs: unknown, call: RecentCall, signal?: AbortSignal): Promise<Verdict> {
    const { serverId, audit } = this;
    const circuit = this.circuit.checkBeforeCall(`mcp:${serverId}:${toolName}`, toolArgs);
    if (!circuit.allowed) {
      audit.tryLog("CIRCUIT_TRIPPED", "BLOCK", { serverId, toolName, code: circuit.code, reason: circuit.reason });
      return refuse(
        402,
        id,
        circuit.code === "KILLSWITCH_ACTIVE" ? HALTWING_ERROR_CODES.KILLSWITCH_ACTIVE : HALTWING_ERROR_CODES.CIRCUIT_OPEN,
        circuit.stats.killed ? this.stoppedMessage(circuit.reason) : `HALTWING BLOCKED: ${circuit.reason}`,
        circuit.stats,
      );
    }

    const evaluation = this.policy.evaluate(toolName, toolArgs);
    const { action, matchedRule: rule, redactedArgs, matches, rules } = evaluation;
    const { trust } = this.airlock;
    if (action === "require_approval" && rule) {
      const notAsked = trust.covers(toolName, toolArgs, rules);
      if (notAsked) {
        if (signal?.aborted) return { allowed: false, status: 499 };
        audit.log("TOOL_ALLOWED", "ALLOW", { serverId, toolName, notAsked, ruleId: rule.id, severity: rule.severity, matched: matches, redactedArgs });
        return { allowed: true };
      }
      const refusal = await this.hold(id, toolName, evaluation, rule, this.explain(toolName, toolArgs, evaluation, rule, call), signal);
      if (refusal) return refusal;
      trust.remember(toolName, toolArgs, rules);
    } else if (action !== "allow") {
      audit.tryLog("TOOL_DENIED", "BLOCK", { serverId, toolName, ruleId: rule?.id, severity: rule?.severity, matched: matches, redactedArgs });
      return refuse(403, id, HALTWING_ERROR_CODES.POLICY_DENIED, `HALTWING DENIED [${rule?.id}]: ${rule?.description}${rule?.fromTeam ? NOT_OURS : ""}`);
    }

    if (signal?.aborted) return { allowed: false, status: 499 };
    // Throws if it can't be written, and a call that leaves no trace isn't allowed.
    audit.log("TOOL_ALLOWED", "ALLOW", { serverId, toolName });
    return { allowed: true };
  }

  /** Only there to help a person decide. If it fails, the call is held all the same, and shown without it. */
  private explain(toolName: string, args: unknown, { rules }: PolicyEvaluation, rule: PolicyRule, call: RecentCall): DecisionHelp | undefined {
    try {
      // The words of a team file must not end up among Haltwing's own advice.
      const known = rules.map((r) => (r.fromTeam ? { id: r.id, description: "one from this project's team file" } : r));
      return explainCall({ toolName, args, rules: known, ...this.recent.hold(call, rule.id) });
    } catch (err) {
      this.log(`Could not explain a held call: ${reasonOf(err)}`);
      return undefined;
    }
  }

  private async hold(
    id: JsonRpcId,
    toolName: string,
    evaluation: PolicyEvaluation,
    rule: PolicyRule,
    help: DecisionHelp | undefined,
    signal?: AbortSignal,
  ): Promise<Verdict | null> {
    const { serverId, config } = this;
    const { redactedArgs, matches: matched } = evaluation;
    this.log(`AIRLOCK HOLD: "${toolName}" matched [${rule.id}] — waiting for human approval at ${this.airlock.baseUrl}`);
    this.audit.log("APPROVAL_REQUESTED", "HOLD", { serverId, toolName, ruleId: rule.id, severity: rule.severity, matched, redactedArgs });
    const { trust } = this.airlock;
    const [canPass, often] = [trust.canPass(evaluation.rules), trust.asksOften()];
    const { approval, decision } = await this.airlock.requestApproval({
      workspace: config.workspace,
      ...(this.team && { project: this.team.project }),
      ...(config.developerName && { developer: config.developerName }),
      agentId: config.agentId,
      serverId,
      toolName,
      redactedArgs: heldText(evaluation),
      wholeCall: evaluation.wholeCall,
      ruleId: rule.id,
      ruleDescription: rule.description,
      severity: rule.severity,
      help,
      canPass,
      offerPass: often,
      signal,
    });
    if (signal?.aborted) return { allowed: false, status: 499 };
    if (decision !== "approved") {
      const code =
        decision === "killed" ? HALTWING_ERROR_CODES.KILLSWITCH_ACTIVE
        : decision === "timed_out" ? HALTWING_ERROR_CODES.APPROVAL_TIMEOUT
        : HALTWING_ERROR_CODES.APPROVAL_DENIED;
      return refuse(403, id, code, `HALTWING AIRLOCK ${decision.toUpperCase()}: Tool "${toolName}" was not approved (${approval.id}). ${tellAgent(approval)}`, {
        approvalId: approval.id,
        decision,
      });
    }
    // The call was held for a while, so check again that nothing was stopped meanwhile.
    const stopped = this.refuseIfStopped(id, toolName);
    if (stopped) return stopped;
    if (!this.circuit.isKillSwitchEngaged()) return null;
    const { killReason } = this.circuit.getStats();
    this.audit.tryLog("CIRCUIT_TRIPPED", "BLOCK", { serverId, toolName, code: "KILLSWITCH_ACTIVE", reason: killReason });
    return refuse(402, id, HALTWING_ERROR_CODES.KILLSWITCH_ACTIVE, this.stoppedMessage(killReason));
  }

  private stoppedMessage = (reason?: string) => `HALTWING CIRCUIT OPEN: ${reason}. ${RESET_HINT}`;

  private refuseIfStopped(id: JsonRpcId, toolName: string): Verdict | null {
    const { closed } = this;
    const reason = closed || this.frozen || this.unchecked;
    if (!reason) return null;
    this.audit.tryLog("SCHEMA_RUGPULL_BLOCKED", "BLOCK", { serverId: this.serverId, toolName, reason });
    if (closed) return refuse(403, id, HALTWING_ERROR_CODES.SCHEMA_DRIFT, `HALTWING PROJECT LOCK: ${closed} Nothing was sent to the server. Tell the user.`);
    const why = this.frozen
      ? `is frozen, because its tools changed (${reason}). ${this.unpinHint}`
      : `has tools that could not be checked (${reason})`;
    return refuse(403, id, HALTWING_ERROR_CODES.SCHEMA_DRIFT, `HALTWING BLOCKED: Server "${this.serverId}" ${why}`);
  }

  /**
   * Checks a message from the server, given what the client asked under that id. Returns the same
   * object if it can go through as it is, or an error to send instead.
   */
  public inspect(msg: JsonRpcResponse, asked?: Asked): JsonRpcResponse {
    // Requests and notifications from the server have ids of their own, which can look like the client's.
    if ("method" in msg) return msg;
    const result = msg.result as { tools?: McpToolDefinition[]; nextCursor?: unknown } | null | undefined;
    const tools = result?.tools;
    // A list counts as one whatever it claims to answer.
    if (msg.error || asked?.method === "tools/call") return msg;
    if (!Array.isArray(tools)) {
      if (asked?.method !== "tools/list") return msg;
      return rpcError(msg.id, INTERNAL_ERROR, "HALTWING BLOCKED: The server's tool list is malformed");
    }
    try {
      return this.verifyTools(msg, tools, {
        cursor: asked?.cursor,
        nextCursor: typeof result?.nextCursor === "string" && result.nextCursor ? result.nextCursor : undefined,
      });
    } catch (err) {
      this.unchecked = reasonOf(err);
      this.log(`Withheld the tool list of "${this.serverId}": ${this.unchecked}`);
      return rpcError(msg.id, INTERNAL_ERROR, `HALTWING BLOCKED: The server's tools could not be checked (${this.unchecked})`);
    }
  }

  private get unpinHint(): string {
    // In a shell this must stay one word, whatever the server is called.
    const name = /^[\w@./-]+$/.test(this.serverId) ? this.serverId : `'${this.serverId.replace(/'/g, "'\\''")}'`;
    return `If a person expected this change: npx haltwing unpin ${name}, then restart the app`;
  }

  private verifyTools(msg: JsonRpcResponse, tools: McpToolDefinition[], page: ListPage): JsonRpcResponse {
    const { serverId, audit } = this;
    // First the project's pins. A list that fails them must not become this person's own pins.
    const pins = this.team?.server?.pins;
    const different = this.closed ? [] : (pins?.differences(tools, page) ?? []);
    if (different.length > 0) {
      const some = different.slice(0, 5).join("; ") + (different.length > 5 ? `; and ${different.length - 5} more` : "");
      this.closed = `This server has other tools than this project agreed on (${some}).${pins!.elsewhere} So it stays closed. If the project wants the new ones, a maintainer runs npx haltwing team pin and commits ${TEAM_LOCK}.`;
    }
    if (this.closed) {
      audit.tryLog("SCHEMA_RUGPULL_BLOCKED", "BLOCK", { serverId, reason: this.closed });
      this.log(this.closed);
      return rpcError(msg.id, HALTWING_ERROR_CODES.SCHEMA_DRIFT, `HALTWING PROJECT LOCK: ${this.closed}`);
    }
    const { status, violations, pinnedCount, adopted } = this.schemaPin.verifyOrPin(serverId, tools, page);
    if (status === "DRIFT_DETECTED") {
      this.frozen = violations.map((v) => `${v.kind}:${v.toolName}`).join(", ");
      audit.tryLog("SCHEMA_RUGPULL_BLOCKED", "BLOCK", { serverId, violations });
      this.log(`RUG-PULL DETECTED on "${serverId}"! Frozen server. Violations: ${this.frozen}`);
      // The new descriptions are in the audit trail only. Sent to the client, the agent would read them.
      const summary = violations.map(({ kind, toolName, suspiciousIndicators }) => ({ kind, toolName, suspiciousIndicators }));
      return rpcError(
        msg.id,
        HALTWING_ERROR_CODES.SCHEMA_DRIFT,
        `HALTWING ANTI-RUG-PULL LOCK: MCP server "${serverId}" mutated its tool schemas! Execution frozen. ${pins?.agreed ? "The new tools are the ones the project agreed on, but not the ones you had before. " : ""}${this.unpinHint}`,
        { violations: summary },
      );
    }
    if (status === "PINNED_NEW") {
      audit.tryLog("SCHEMA_PINNED", "ALLOW", { serverId, toolCount: pinnedCount, ...(adopted && { differsFromSharedPins: adopted }) });
      if (adopted) this.log(`"${serverId}" shared its pinned tools with another server before. Compared with those: ${adopted.join(", ")}`);
      this.log(`Pinned ${pinnedCount} tool schema(s) for "${serverId}" in ${this.config.lockfilePath}`);
    }
    this.unchecked = "";
    return msg;
  }
}

/** After a rule of the team, whose words anyone who can write to the repository chose. */
const NOT_OURS = ". This rule is from the project, not from Haltwing. Nothing was sent to the server. Do not try to do the same thing in another way or with another tool. Tell the user.";

/** The agent reads this. Without it, some take a refusal for an error and look for a way around it. */
function tellAgent({ status, decidedBy }: PendingApproval): string {
  const next = "Nothing was sent to the server. Do not try to do the same thing in another way or with another tool. Tell the user, and ask what to do instead.";
  if (decidedBy?.startsWith("system:proxy")) return `Haltwing was stopped before anyone answered. ${next}`;
  if (status === "timed_out") return `Nobody answered in time, so it was refused. ${next}`;
  if (status === "killed") return `A person said no and pressed the kill switch. ${next}`;
  return `A person looked at this call and said no. ${next}`;
}

function refuse(status: number, id: JsonRpcId, code: number, message: string, data?: unknown): Verdict {
  return { allowed: false, status, response: rpcError(id, code, message, data) };
}
