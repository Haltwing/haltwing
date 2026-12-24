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

export function loadConfig(configPath?: string): HaltwingConfig {
  const candidate = configPath ?? path.resolve(process.cwd(), "haltwing.config.json");
  if (!fs.existsSync(candidate)) {
    return structuredClone(DEFAULT_CONFIG);
  }
  const raw = JSON.parse(fs.readFileSync(candidate, "utf8")) as Partial<HaltwingConfig>;
  return {
    ...structuredClone(DEFAULT_CONFIG),
    ...raw,
    circuitBreaker: {
      ...DEFAULT_CONFIG.circuitBreaker,
      ...(raw.circuitBreaker ?? {}),
    },
    rules: raw.rules ?? structuredClone(DEFAULT_CONFIG.rules),
  };
}
