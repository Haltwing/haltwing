import type { DecisionHelp } from "./shields/explain.js";

export type JsonRpcId = string | number | null;

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: JsonRpcId;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcError {
  code: number;
  message: string;
  data?: unknown;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: JsonRpcId;
  result?: unknown;
  error?: JsonRpcError;
}

export interface McpToolDefinition {
  name: string;
  title?: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  outputSchema?: Record<string, unknown>;
  annotations?: Record<string, unknown>;
}

export interface PinnedToolRecord {
  name: string;
  sha256: string;
  description: string;
  inputSchemaJson: string;
  /** Hash of the title, annotations and output schema, or null if there are none. */
  extrasSha256?: string | null;
  pinnedAt: string;
}

export interface ServerPinRecord {
  serverId: string;
  pinnedAt: string;
  tools: Record<string, PinnedToolRecord>;
  /**
   * Set by `haltwing setup` if several servers used this name before, so these tools may belong to another
   * one. The first complete tool list settles it, and removes this.
   */
  sharedBefore?: string;
}

/** Where logins to a remote server go. Holds no secrets: a client id is public. */
export interface LoginPin {
  issuer: string;
  clients: Array<{ clientId: string; redirectUris: string[]; callback: string }>;
}

export interface SchemaLockfile {
  version: 1;
  servers: Record<string, ServerPinRecord>;
  logins?: Record<string, LoginPin>;
}

export interface SchemaDriftViolation {
  kind: "MODIFIED_TOOL" | "NEW_UNPINNED_TOOL" | "REMOVED_TOOL";
  toolName: string;
  expectedHash?: string;
  actualHash?: string;
  previousDescription?: string;
  currentDescription?: string;
  suspiciousIndicators: string[];
}

export type PolicyAction = "allow" | "deny" | "require_approval";
export type RuleSeverity = "low" | "medium" | "high" | "critical";

export interface PolicyRule {
  id: string;
  action: PolicyAction;
  description: string;
  toolPattern: string;
  argPattern?: string;
  severity: RuleSeverity;
  /** From the team file of the project, which anyone who can write to the repository can change. */
  fromTeam?: boolean;
}

export interface CircuitBreakerConfig {
  maxSpendUsdPerHour: number;
  maxSpendUsdPerDay: number;
  maxIdenticalCallsInWindow: number;
  maxErrorsInWindow: number;
  windowMs: number;
}

export interface HaltwingConfig {
  workspace: string;
  agentId: string;
  failMode: "closed" | "open";
  lockfilePath: string;
  auditLogPath: string;
  killSwitchFile: string;
  /** Public half of the operator passcode, written by `haltwing passcode`. */
  operatorFile: string;
  airlockPort: number;
  approvalTimeoutMs: number;
  slackWebhookUrl?: string;
  slackSigningSecret?: string;
  telegramBotToken?: string;
  telegramChatId?: string;
  controlPlaneWebhookUrl?: string;
  /** What this person wants to be called in a channel that a team shares. Only ever set by hand. */
  developerName?: string;
  /** Whether held calls may ask for a finger, on a Mac where `haltwing setup` turned that on. */
  touchId: boolean;
  circuitBreaker: CircuitBreakerConfig;
  rules: PolicyRule[];
}

export type ApprovalStatus = "pending" | "approved" | "denied" | "killed" | "timed_out";

export interface PendingApproval {
  id: string;
  createdAt: string;
  expiresAt: string;
  workspace: string;
  /** The folder of the project whose rules count, and whose computer this is. For channels that a team shares. */
  project?: string;
  developer?: string;
  agentId: string;
  serverId: string;
  toolName: string;
  redactedArgs: string;
  ruleId: string;
  ruleDescription: string;
  severity: RuleSeverity;
  status: ApprovalStatus;
  decidedAt?: string;
  decidedBy?: string;
  /** What the call would do, in plain words. Missing if it could not be worked out, or from an older proxy. */
  help?: DecisionHelp;
  /** Set once the call was refused: that it never reached the server. */
  stopped?: string;
  /** Whether a Touch ID popup asks for this call now, or there were enough popups lately. */
  touchId?: "asking" | "enough";
}

export interface AuditEntry {
  seq: number;
  timestamp: string;
  workspace: string;
  agentId: string;
  event:
    | "SCHEMA_PINNED"
    | "SCHEMA_RUGPULL_BLOCKED"
    | "TOOL_ALLOWED"
    | "TOOL_DENIED"
    | "APPROVAL_REQUESTED"
    | "APPROVAL_DECIDED"
    | "CIRCUIT_TRIPPED"
    | "KILLSWITCH_ENGAGED"
    | "KILLSWITCH_RESET"
    | "ASKING_PAUSED"
    | "ASKING_RESUMED"
    | "LLM_REQUEST_ALLOWED"
    | "LLM_REQUEST_BLOCKED";
  decision: "ALLOW" | "BLOCK" | "HOLD";
  details: Record<string, unknown>;
  prevHash: string;
  hash: string;
}

export const HALTWING_ERROR_CODES = {
  POLICY_DENIED: -32001,
  CIRCUIT_OPEN: -32002,
  SCHEMA_DRIFT: -32003,
  APPROVAL_DENIED: -32004,
  APPROVAL_TIMEOUT: -32005,
  KILLSWITCH_ACTIVE: -32006,
} as const;
