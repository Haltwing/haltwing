import fs from "node:fs";
import path from "node:path";
import { haltwingHome } from "./shields/operator.js";
import type { HaltwingConfig } from "./types.js";

// The website carries a copy of these patterns, and haltwing.config.example.json the finished rules. Change all three together.
const r = String.raw;
// A run of white space, or a comment. Every length below is limited, so that a hostile text can't make matching slow.
const BLANK = r`(?:\s+(?!\s)|/\*(?:[^*]|\*(?!/)){0,500}\*/|--[^\n]{0,500}\n)`;
const GAP = r`${BLANK}{1,20}`;
// Nobody needs more comments than that in one place, so they count as an attempt to hide what follows.
const TOO_MANY = r`${BLANK}{21}`;
const STATEMENT_END = r`(${BLANK}{0,20}(;|$)|${TOO_MANY})`;
const NAME = r`[\w."\x60\[\]]{1,200}`;
const DESTRUCTIVE_SQL = r`(\b(DROP${GAP}(TABLE|DATABASE|SCHEMA)|(TRUNCATE|ALTER)${GAP}TABLE|DELETE${GAP}FROM${GAP}${NAME}${STATEMENT_END}|(DROP|TRUNCATE|ALTER|DELETE|DELETE${GAP}FROM)${TOO_MANY})|"sql"\s*:\s*"\s*TRUNCATE${GAP}${NAME})`;
// Without the word TABLE it could be plain English, so this one is only for tools that run SQL, and for a whole statement.
const SQL_TOOL = r`^(?!.*(search|docs)).*(sql|quer|exec|migrat|db|database|statement)`;
const TABLES = r`(ONLY${GAP})?${NAME}(\s*\*)?(\s*,\s*(ONLY${GAP})?${NAME}(\s*\*)?){0,50}`;
const TRUNCATE = r`(^|;|\*/|\n)[^\S\n]*TRUNCATE(${TOO_MANY}|${GAP}${TABLES}(${GAP}(RESTART|CONTINUE)${GAP}IDENTITY)?(${GAP}(CASCADE|RESTRICT))?${STATEMENT_END})`;
const FLAGS = r`(-\S{0,100}\s+){0,20}`;
// The home folder itself, or everything in it. A folder in it is fine.
const HOME = r`(~|\$HOME(?!\w)|\$\{HOME\})["'\\]{0,3}(/["'\\]{0,3}[.*]{0,3})?["'\\]{0,3}(?=[\s;&|)]|$)`;
const SHELL_WIPE = r`(\bg?rm\s+(?=${FLAGS}-([a-z]{0,20}r|-recursive))(?=${FLAGS}-([a-z]{0,20}f|-force))${FLAGS}["'\\]{0,3}(/|${HOME})|mkfs\.|dd\s+if=|:\(\)\{\s*:\|:\&\s*\};:)`;
// `.env`, `.env.local` and so on, but not `.env.example`.
const ENV_FILE = r`\.env(?![a-z0-9])(?!([._-]{1,3}[a-z0-9]{1,30}){0,3}[._-]{1,3}(example|sample|template|dist)(?![a-z0-9_-]))`;
// `process.env` in code isn't a file. The names in MAYBE_CODE can be either, so a person decides.
const IN_CODE = r`(^|[^/\\\w])(process\??|import\.meta|deno|bun)`;
const MAYBE_CODE = r`(^|[^/\\\w])(process\??|import\.meta|deno|bun|ctx|context|this|self|globalthis|window|[ce])`;
const READS_FIELD = r`\??\.(?!(local|prod|production|dev|development|stag|stage|staging|test|bak|backup|old|orig|save|copy|enc)(?![a-z]))[a-z_$]|\??\.?\[`;
// Any file in .ssh is a key, except the ones that are known not to be.
const SSH_KEY = r`\.ssh["']?[/\\]{1,4}(?!(config|known_hosts|known_hosts\.old|[\w.*-]{0,100}\.pub)(?![\w./\\-]))[\w*?{[]|\.ssh(?![\w.-])[^\n]{0,200}\bid_(rsa|dsa|ecdsa|ed25519)(_sk)?(?![\w-]|\.pub)`;
const SECRET_FILE = r`(${SSH_KEY}|\.aws/credentials|^(\S*|([a-z]:|~|\.{1,2}|file://)?[/\\][^\n]*)(?<!${MAYBE_CODE})${ENV_FILE}[\w./\\-]{0,100}\s{0,10}$|"(cmd|command|commands|script|args|argv|shell|exec|run|bash)"\s*:\s*(\[[^\]]{0,1000})?"([^"\\]|\\.){0,10000}(?<!${MAYBE_CODE})${ENV_FILE})`;
const ENV_MENTION = r`((?<![\w?])${ENV_FILE}|[/\\][\w.-]{0,100}${ENV_FILE}|(?<!${IN_CODE})${ENV_FILE}(?!${READS_FIELD}))`;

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
      argPattern: DESTRUCTIVE_SQL,
      severity: "critical",
    },
    {
      id: "approve-sql-truncate",
      action: "require_approval",
      description: "Hold TRUNCATE without the word TABLE, in tools that run SQL",
      toolPattern: SQL_TOOL,
      argPattern: TRUNCATE,
      severity: "critical",
    },
    {
      id: "block-shell-wipe",
      action: "deny",
      description: "Hard-block destructive shell wipe commands",
      toolPattern: ".*",
      argPattern: SHELL_WIPE,
      severity: "critical",
    },
    {
      id: "block-secret-exfil",
      action: "deny",
      description: "Hard-block reading or writing private SSH keys, AWS credentials or .env files",
      toolPattern: ".*",
      argPattern: SECRET_FILE,
      severity: "critical",
    },
    {
      id: "approve-env-mention",
      action: "require_approval",
      description: "Require human approval when text mentions a .env file, in case it is a way to read it",
      toolPattern: ".*",
      argPattern: ENV_MENTION,
      severity: "medium",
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
  const defaults = DEFAULT_CONFIG.rules.map((rule) => rule.id);
  if (raw.rules && !config.rules.some((rule) => defaults.includes(rule.id))) {
    process.stderr.write(`[haltwing] ${candidate}: its rules replace the built-in ones, so nothing here stops ${defaults.slice(0, 3).join(", ")}. Leave "rules" out to use the built-in ones\n`);
  }
  if (unknown.length > 0) process.stderr.write(`[haltwing] ${candidate}: unknown settings, ignored: ${unknown.join(", ")}\n`);
  return config;
}
