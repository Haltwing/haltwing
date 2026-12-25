import fs from "node:fs";
import path from "node:path";
import { haltwingHome } from "./shields/operator.js";
import type { HaltwingConfig } from "./types.js";

export const DEFAULT_CONFIG: HaltwingConfig = {
  workspace: "default",
  agentId: "local-agent",
  failMode: "closed",
  lockfilePath: path.resolve(process.cwd(), "haltwing.lock.json"),
  auditLogPath: path.resolve(process.cwd(), "haltwing.audit.jsonl"),
  killSwitchFile: path.resolve(process.cwd(), "HALTWING_KILLSWITCH"),
  operatorFile: path.join(haltwingHome(), "operator.json"),
  airlockPort: 8788,
  approvalTimeoutMs: 60_000,
  slackWebhookUrl: process.env.HALTWING_SLACK_WEBHOOK ?? "",
  slackSigningSecret: process.env.HALTWING_SLACK_SIGNING_SECRET ?? "",
  telegramBotToken: process.env.HALTWING_TELEGRAM_BOT_TOKEN ?? "",
  telegramChatId: process.env.HALTWING_TELEGRAM_CHAT_ID ?? "",
  controlPlaneWebhookUrl: process.env.HALTWING_WEBHOOK_URL ?? "",
  circuitBreaker: {
    maxSpendUsdPerHour: 10.0,
    maxSpendUsdPerDay: 50.0,
    maxIdenticalCallsInWindow: 5,
    maxErrorsInWindow: 6,
    windowMs: 60_000,
  },
  rules: [
    {
      id: "block-destructive-sql",
      action: "require_approval",
      description: "Hold destructive SQL (DROP, TRUNCATE, ALTER, unbounded DELETE) at the Airlock",
      toolPattern: ".*",
      argPattern:
        "\\b(DROP\\s+(TABLE|DATABASE|SCHEMA)|TRUNCATE\\s+TABLE|ALTER\\s+TABLE|DELETE\\s+FROM\\s+[\\w.\"`]+\\s*(;|$))",
      severity: "critical",
    },
    {
      id: "block-shell-wipe",
      action: "deny",
      description: "Hard-block destructive shell wipe commands",
      toolPattern: ".*",
      argPattern: "(rm\\s+-rf\\s+/|mkfs\\.|dd\\s+if=|:\\(\\)\\{\\s*:\\|:\\&\\s*\\};:)",
      severity: "critical",
    },
    {
      id: "block-secret-exfil",
      action: "deny",
      description: "Hard-block direct reads of private SSH keys or .env secrets",
      toolPattern: ".*",
      argPattern: "(\\.ssh/id_(rsa|ed25519)|\\.aws/credentials|\\.env(\\.local|\\.production)?\\b)",
      severity: "critical",
    },
    {
      id: "approve-money-movement",
      action: "require_approval",
      description: "Require human approval for refunds, payouts, transfers, or billing mutations",
      toolPattern: "(stripe|refund|payout|transfer|charge|invoice)",
      severity: "high",
    },
    {
      id: "approve-bulk-outbound",
      action: "require_approval",
      description: "Require human approval before sending external emails or bulk messages",
      toolPattern: "(send_email|bulk_email|broadcast|send_sms)",
      severity: "medium",
    },
  ],
};

const POLICY_ACTIONS = ["allow", "deny", "require_approval"];
const RULE_SEVERITIES = ["low", "medium", "high", "critical"];

/**
 * Finds settings that would quietly switch a protection off. A cap of "ten" compares false with
 * every number, so it never trips, and a rule with the action "block" isn't any known action.
 */
function configProblems(config: HaltwingConfig): string[] {
  const problems: string[] = [];
  const need = (ok: boolean, message: string) => void (ok || problems.push(message));
  const isText = (v: unknown): v is string => typeof v === "string" && v !== "";
  for (const key of ["workspace", "agentId", "lockfilePath", "auditLogPath", "killSwitchFile", "operatorFile"] as const) {
    need(isText(config[key]), `${key} must be text`);
  }
  need(Number.isInteger(config.airlockPort) && config.airlockPort >= 0 && config.airlockPort < 65536, "airlockPort must be a port number");
  const { approvalTimeoutMs } = config;
  // Node turns a longer timer into an instant one.
  need(Number.isFinite(approvalTimeoutMs) && approvalTimeoutMs > 0 && approvalTimeoutMs < 2 ** 31, "approvalTimeoutMs must be a number of milliseconds, at most 24 days");
  for (const [key, value] of Object.entries(config.circuitBreaker)) {
    if (key in DEFAULT_CONFIG.circuitBreaker) need(typeof value === "number" && value >= 0, `circuitBreaker.${key} must be a number`);
    else problems.push(`circuitBreaker.${key} isn't a setting`);
  }
  if (!Array.isArray(config.rules)) return [...problems, "rules must be a list"];
  config.rules.forEach((rule, i) => {
    const name = `rules[${i}]${isText(rule?.id) ? ` (${rule.id})` : ""}`;
    if (typeof rule !== "object" || rule === null) return void problems.push(`${name} must be an object`);
    need(isText(rule.id), `${name} needs an id`);
    need(POLICY_ACTIONS.includes(rule.action), `${name}: action must be one of ${POLICY_ACTIONS.join(", ")}`);
    need(RULE_SEVERITIES.includes(rule.severity), `${name}: severity must be one of ${RULE_SEVERITIES.join(", ")}`);
    need(isText(rule.toolPattern), `${name} needs a toolPattern`);
    for (const key of ["toolPattern", "argPattern"] as const) {
      try {
        new RegExp(rule[key] ?? "");
      } catch {
        problems.push(`${name}: ${key} isn't a valid regular expression`);
      }
    }
  });
  return problems;
}

/** Throws if the file can't be trusted to mean what its author wanted. */
export function loadConfig(configPath?: string, { validate = true } = {}): HaltwingConfig {
  const candidate = configPath ?? path.resolve(process.cwd(), "haltwing.config.json");
  if (!fs.existsSync(candidate)) {
    if (configPath !== undefined) throw new Error(`Config file not found: ${candidate}`);
    return structuredClone(DEFAULT_CONFIG);
  }
  let raw: Partial<HaltwingConfig>;
  try {
    raw = JSON.parse(fs.readFileSync(candidate, "utf8").replace(/^\uFEFF/, "")) as Partial<HaltwingConfig>;
  } catch (err) {
    throw new Error(`${candidate} can't be read: ${err instanceof Error ? err.message : String(err)}`);
  }
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) throw new Error(`${candidate} must hold a JSON object`);
  const config = {
    ...structuredClone(DEFAULT_CONFIG),
    ...raw,
    circuitBreaker: {
      ...DEFAULT_CONFIG.circuitBreaker,
      ...(raw.circuitBreaker ?? {}),
    },
    rules: raw.rules ?? structuredClone(DEFAULT_CONFIG.rules),
  };
  if (!validate) return config;
  if (Array.isArray(config.rules)) {
    // Only shown to people, so a rule without them still works.
    config.rules = config.rules.map((rule) => rule && { ...rule, severity: rule.severity ?? "high", description: rule.description ?? "" });
  }
  const problems = configProblems(config);
  if (problems.length > 0) throw new Error(`${candidate} has ${problems.length === 1 ? "a problem" : "problems"}:\n  ${problems.join("\n  ")}`);
  const unknown = Object.keys(raw).filter((key) => !(key in DEFAULT_CONFIG) && !key.startsWith("$"));
  if (unknown.length > 0) process.stderr.write(`[haltwing] ${candidate}: unknown settings, ignored: ${unknown.join(", ")}\n`);
  return config;
}
