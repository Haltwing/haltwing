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
// The same goes for one that is longer than BLANK reads. A long line after "--" can also be plain English, so OTHER_SQL has that one.
const TOO_LONG = r`${BLANK}{0,20}/\*(?:[^*]|\*(?!/)){501}`;
const HIDES = r`(${TOO_MANY}|${TOO_LONG})`;
const STATEMENT_END = r`(${BLANK}{0,20}(;|$)|${HIDES})`;
const NAME = r`[\w."\x60\[\]]{1,200}`;
// A condition that is always true is none.
const ALWAYS = r`${GAP}WHERE${GAP}(1\s{0,9}=\s{0,9}1|TRUE)`;
// Adding to a table loses nothing. After a comma only another ADD or a number may follow, so nothing else can ride along.
// In the JSON text a line break is the two characters \n, and a quote has a \ in front.
const SOFT_GAP = r`(?:\s|\\[nrt]){1,20}`;
const ONLY_ADDS = r`${SOFT_GAP}(IF${SOFT_GAP}EXISTS${SOFT_GAP})?(ONLY${SOFT_GAP})?[\w."\x60\[\]\\]{1,200}?${SOFT_GAP}ADD\b(?![^;]{0,2000}\b(DROP|ALTER|RENAME|MODIFY|CHANGE|TRUNCATE|REMOVE|DISCARD|EXCHANGE|DELETE)\b)([^;,]|,(?=(?:\s|\\[nrt]){0,20}(ADD\b|\d))){1,2000}(;|$|"\s{0,5}[,}])`;
// Turning on row level security only makes a table harder to read. Nothing else may be in the same statement.
const ONLY_LOCKS = r`${SOFT_GAP}(IF${SOFT_GAP}EXISTS${SOFT_GAP})?(ONLY${SOFT_GAP})?[\w."\x60\[\]\\]{1,200}?${SOFT_GAP}(ENABLE|FORCE)${SOFT_GAP}ROW${SOFT_GAP}LEVEL${SOFT_GAP}SECURITY(?:\s|\\[nrt]){0,20}(;|$|"\s{0,5}[,}])`;
const DESTRUCTIVE_SQL = r`(\b(DROP${GAP}(TABLE|DATABASE|SCHEMA)|TRUNCATE${GAP}TABLE|ALTER${GAP}TABLE(?!${ONLY_ADDS}|${ONLY_LOCKS})|DELETE${GAP}FROM${GAP}${NAME}(${ALWAYS})?${STATEMENT_END}|(DROP|TRUNCATE|ALTER|DELETE${GAP}FROM)${HIDES}|DELETE${TOO_MANY})|"sql"\s*:\s*"\s*TRUNCATE${GAP}${NAME})`;
// Without the word TABLE it could be plain English, so this one is only for tools that run SQL, and for a whole statement.
const SQL_TOOL = r`^(?!.*(search|docs)).*(sql|quer|exec|migrat|db|database|statement)`;
const TABLES = r`(ONLY${GAP})?${NAME}(\s*\*)?(\s*,\s*(ONLY${GAP})?${NAME}(\s*\*)?){0,50}`;
const TRUNCATE = r`(^|;|\*/|\n)[^\S\n]*TRUNCATE(${HIDES}|${GAP}${TABLES}(${GAP}(RESTART|CONTINUE)${GAP}IDENTITY)?(${GAP}(CASCADE|RESTRICT))?${STATEMENT_END})`;
const OTHER_SQL = r`(^|[;\n"']|\*/)[^\S\n]*(DROP${GAP}(MATERIALIZED${GAP})?(VIEW|USER|ROLE)${GAP}[\w"'\x60\[]|(DROP|TRUNCATE|ALTER|DELETE(${GAP}FROM)?)${BLANK}{0,20}--[^\n]{501})`;
// The mistakes that look fine at a glance: deleting whatever a search finds (LIKE '%test%' finds Testa too), and changing every row
// because the WHERE is missing. Deleting by id, by date or by status goes through.
const GUESS = r`(?:\b(?:I?LIKE|RLIKE|REGEXP|SIMILAR${GAP}TO)\b|\s!?~)`;
const WIDE_SQL = r`(\bDELETE${GAP}FROM${GAP}(ONLY${GAP})?${NAME}(?=\s|/)(?=[^;]{0,2000}?${GUESS})|(^|[;\n")]|\*/)[^\S\n]*UPDATE${GAP}(ONLY${GAP})?${NAME}(${GAP}(AS${GAP})?\w{1,60})?${GAP}SET\b(?![^;]{0,4000}\b(WHERE|LIMIT)\b))`;
const FLAGS = r`(-\S{0,100}\s+){0,20}`;
// The home folder itself, or everything in it. A folder in it is fine.
const HOME = r`(~|\$HOME(?!\w)|\$\{HOME\})["'\\]{0,3}(/["'\\]{0,3}[.*]{0,3})?["'\\]{0,3}(?=[\s;&|)]|$)`;
const SHELL_WIPE = r`(\bg?rm\s+(?=${FLAGS}-([a-z]{0,20}r|-recursive))(?=${FLAGS}-([a-z]{0,20}f|-force))${FLAGS}["'\\]{0,3}(/|${HOME})|mkfs\.|dd\s+if=|:\(\)\{\s*:\|:\&\s*\};:)`;
// Without -f it asks or stops at the first problem, and "~//" is a typo rather than an attack. So these wait for a person.
const EVERYTHING = r`["'\\]{0,3}(~|\$HOME(?!\w)|\$\{HOME\}|(?=/))["'\\]{0,3}(/["'\\]{0,3}){0,5}[.*]{0,3}["'\\]{0,3}(?=[\s;&|)]|$)`;
const WIDE_DELETE = r`(\bg?rm\s+(?=${FLAGS}-([a-z]{0,20}r|-recursive))${FLAGS}${EVERYTHING}|\bfind\s+${EVERYTHING}\s+(-(xdev|mount|depth|(type|mindepth|maxdepth)\s+\w{1,9})\s+){0,5}-delete(?![\w-]))`;
// `.env`, `.env.local` and so on, but not `.env.example`.
const ENV_FILE = r`\.env(?![a-z0-9])(?!([._-]{1,3}[a-z0-9]{1,30}){0,3}[._-]{1,3}(example|sample|template|dist)(?![a-z0-9_-]))`;
// `process.env` in code isn't a file. The names in MAYBE_CODE can be either, so a person decides.
const IN_CODE = r`(^|[^/\\\w])(process\??|import\.meta|deno|bun)`;
const MAYBE_CODE = r`(^|[^/\\\w])(process\??|import\.meta|deno|bun|ctx|context|this|self|globalthis|window|[ce])`;
const READS_FIELD = r`\??\.(?!(local|prod|production|dev|development|stag|stage|staging|test|bak|backup|old|orig|save|copy|enc)(?![a-z]))[a-z_$]|\??\.?\[`;
// Any file in .ssh is a key, except the ones that are known not to be.
const NOT_A_KEY = r`(config|known_hosts|known_hosts\.old|[\w.*-]{0,100}\.pub)(?![\w./\\-])`;
// `ssh -i <key>` logs in with a key, and `ssh-keygen -f <key>` makes one. Neither shows it to the agent, so a person may allow it.
const NAMED_AFTER_FLAG = r`(?<![\w.-])(ssh|scp|sftp|ssh-keygen|ssh-copy-id)\s([^\n;|&]{0,200}\s)?-[a-z]{0,5}[if]\s{0,5}["'\\]{0,3}[^\s"';|&<>]{0,200}\.ssh`;
const KEY_IN_IT = r`(["']?[/\\]{1,4}(?!${NOT_A_KEY})[\w*?{[]|(?![\w.-])[^\n]{0,200}\bid_(rsa|dsa|ecdsa|ed25519)(_sk)?(?![\w-]|\.pub))`;
// These two are opposites, so whatever isn't refused for its flag is held.
const SSH_KEY = r`\.ssh(?<!${NAMED_AFTER_FLAG})${KEY_IN_IT}`;
const SSH_KEY_NAMED = r`\.ssh(?<=${NAMED_AFTER_FLAG})${KEY_IN_IT}`;
// As the thing that is copied. As the place to copy to it is fine.
const SSH_FOLDER_COPIED = r`\b(cp|scp|rsync|mv|ditto)\s+${FLAGS}["'\\]{0,3}[^\s;|&"']{0,200}\.ssh["'/\\]{0,5}\s+[^\s;&|#]`;
// `cp .env.example .env` shows no key to anyone. It can replace a real .env, so a person still decides.
const FROM_EXAMPLE = r`\bcp\s{1,5}(-[ni]\s{1,5})?[\w./-]{0,100}\.env\.(example|sample|template|dist)\s{1,5}[\w./-]{0,100}`;
const SECRET_FILE = r`(${SSH_KEY}|\.aws/credentials|^(\S*|([a-z]:|~|\.{1,2}|file://)?[/\\][^\n]*)(?<!${MAYBE_CODE})${ENV_FILE}[\w./\\-]{0,100}\s{0,10}$|"(cmd|command|commands|script|args|argv|shell|exec|run|bash)"\s*:\s*(\[[^\]]{0,1000})?"([^"\\]|\\.){0,10000}(?<!${MAYBE_CODE})(?<!${FROM_EXAMPLE})${ENV_FILE})`;
const ENV_MENTION = r`((?<![\w?])${ENV_FILE}|[/\\][\w.-]{0,100}${ENV_FILE}|(?<!${IN_CODE})${ENV_FILE}(?!${READS_FIELD}))`;

// Tools that only write text for people: a pull request that is called "Drop table support" drops nothing.
const TALKS = "^(?:github[^a-z0-9])?(?:create|open|update|add|edit|write|reply)[^a-z0-9]?(?:to[^a-z0-9]?)?(?:pull[^a-z0-9]?request|issue|(?:issue|review|pull[^a-z0-9]?request)[^a-z0-9]?comment|comment|review)$";
// A migration file with DROP TABLE in it drops nothing until something runs it. A README may say ".env". The file .env itself is SECRET_FILE, whichever tool it is.
const WRITES_FILE = "^(?:write|create|edit)[^a-z0-9]?(?:text[^a-z0-9]?)?files?$";
// Text that only talks about ".env" reads nothing, so tools for messages, notes and the like don't ask. Any other tool might read it.
const ONLY_TEXT = "(?!.*(?:run|exec|shell|bash|terminal|command|cmd|script|python|node|code|eval|repl|console|sandbox|process|file|query|sql)).*(?:message|comment|issue|e?mail|chat|reply|review|ticket|task|memory|draft|page|search|note(?!book)|docs?(?![a-z])|document)";
// "get_refund" can mean "make one", so that one asks.
const ONLY_LISTS = "^(?:[a-z0-9]+[^a-z0-9]+)?(?:list|search|retrieve|fetch|count|read|view|show|describe|find|lookup|get(?![^a-z0-9]?(?:refund|payout)))(?!.*(?:creat|send|pay(?!ment|out)|updat|make|issue|process|approv|cancel|delet|final|void|captur|and))";

/** Between two words of a tool's name. `deleteUser` is read as `delete_User` too. */
const SEP = "[^a-z0-9]+";
const DELETES = "(?:delete|remove|destroy|drop|purge|terminate|deactivate|suspend|wipe|erase|truncate)";
/** What is hard to get back. Only the last word counts, so a table's row or a key result isn't a table or a key. */
const VITAL =
  "(?:users?|accounts?|app(?:lication)?s?|projects?|org(?:ani[sz]ation)?s?|teams?|workspaces?|tenants?|databases?|dbs?|buckets?|clusters?|servers?|services?|" +
  "deployments?|environments?|namespaces?|volumes?|vms?|virtual[^a-z0-9]?machines?|repositor(?:y|ies)|repos?|domains?|customers?|subscriptions?|" +
  "secrets?|credentials?|polic(?:y|ies)|backups?|(?:policy|firewall|security)[^a-z0-9]rules?|dns[^a-z0-9](?:record|zone)s?|hosted[^a-z0-9]zones?|" +
  "(?<!(?:tab|layer|avatar|shape|control)[^a-z0-9])groups?|(?<!(?:list|card|channel)[^a-z0-9])members?|(?<!(?:pivot|html|markdown)[^a-z0-9])tables?|" +
  "(?<!(?:hot|cache|item|object|array|sort|translation)[^a-z0-9])keys?|(?<!(?:row|column|line|item|array|list|tab|page)[^a-z0-9])ind(?:ex|exes|ices)|" +
  "(?<!component[^a-z0-9])instances?|(?<!aria[^a-z0-9])roles?|collections?)";
/** Up to four words in between, but none after which something else is named: a comment from a project, a line by index. */
const WORDS = `(?:(?!(?:from|in|on|at|by|to|of|for|as|with|using|via|and|or)[^a-z0-9])[a-z0-9]+${SEP}){0,4}`;
const NAME_END = `(?=[^a-z0-9]*$|${SEP}(?:by|for|in|with|using|via|and|or|permanently|force|now|async|sync|bulk|batch|tool|v?[0-9]+)(?![a-z0-9]))`;
const VITAL_DELETE =
  `(?<![a-z0-9])(?:(?:${DELETES}${SEP}${WORDS}${VITAL}|cancel${SEP}${WORDS}subscriptions?|pause${SEP}projects?)${NAME_END}|` +
  // Taking a user off a card is ordinary, and out of a group isn't.
  `(?!remove)${DELETES}${SEP}${WORDS}${VITAL}${SEP}from(?![a-z0-9])|remove${SEP}${WORDS}${VITAL}${SEP}from${SEP}${WORDS}${VITAL}${NAME_END}|` +
  `${VITAL}${SEP}${DELETES}${NAME_END})`;

// Tools that reach people or the public. Only what is hard to take back asks: a post in a chat channel, a deploy and the trash don't.
const MAIL_TOOL = `(?<![a-z0-9])(?:send${SEP}(?!e?mail)(?:[a-z0-9]+${SEP}){0,3}?(?:messages?|e?mails?|drafts?|reply)|send${SEP}mail|send${SEP}draft(?:${SEP}e?mail)?|(?:reply|forward)(?:${SEP}(?:all|to|e?mail|message|thread)){0,3})[^a-z0-9]*$`;
/** An email address or a phone number as the one who gets it, or the message to send or answer. In a chat, such as Telegram, that is a message in a chat you share. */
const TO_PERSON =
  r`("((to|cc|bcc)_?)?(to|cc|bcc|recipients?|address|e?mail(_?address)?|phone(_?number)?|number)"\s{0,5}:\s{0,5}(\[\s{0,5}){0,2}"(([^"@\\]|\\.){0,100}@[\w-]|\+?\d[\d ()-]{5,20}")|` +
  r`^\s{0,5}\{(?![^]{0,20000}?"(chat|channel)_?id"\s{0,5}:)[^]{0,1000000}?"(draft|message|e?mail)_?id"\s{0,5}:)`;
const GOES_PUBLIC =
  `(?<![a-z0-9])(?:share${SEP}(?:[a-z0-9]+${SEP}){0,2}(?:files?|folders?|drives?|docs?|documents?|sheets?|spreadsheets?)|` +
  `publish${SEP}(?:[a-z0-9]+${SEP}){0,2}?(?:videos?|posts?|websites?|sites?|themes?|products?|articles?|packages?)(?:${SEP}to${SEP}[a-z0-9]+(?:${SEP}[a-z0-9]+)?)?|(?:website|site|theme)${SEP}publish)[^a-z0-9]*$`;
// A branch with an id is a copy of a database. One in git has a name, and deleting that is everyday work.
const DATA_BRANCH = `(?<![a-z0-9])(?:delete|reset|merge)${SEP}(?:[a-z0-9]+${SEP}){0,2}branch[^a-z0-9]*$`;
const GRAPHQL = "^(?!.*(?:search|docs|schema|introspect|validat)).*(?:graphql|gql)";
const CALLED = r`[\s,]{0,20}\(`;
const GRAPHQL_LOSES = r`\b(delete[a-z]{1,60}|[a-z]{1,60}(delete|cancel)|themePublish|bulkOperationRunMutation)${CALLED}`;
const GRAPHQL_MONEY = r`\b(refund(?!s(?![a-z]))[a-z]{1,60}|[a-z]{1,60}((?<!suggested)refund|capture|void)|[a-z]{0,60}payout[a-z]{0,60}create)${CALLED}`;

export const DEFAULT_CONFIG: HaltwingConfig = {
  workspace: "default",
  agentId: "local-agent",
  failMode: "closed",
  lockfilePath: path.resolve(process.cwd(), "haltwing.lock.json"),
  auditLogPath: path.resolve(process.cwd(), "haltwing.audit.jsonl"),
  killSwitchFile: path.resolve(process.cwd(), "HALTWING_KILLSWITCH"),
  operatorFile: path.join(haltwingHome(), "operator.json"),
  airlockPort: 8788,
  approvalTimeoutMs: 110_000,
  slackWebhookUrl: process.env.HALTWING_SLACK_WEBHOOK ?? "",
  slackSigningSecret: process.env.HALTWING_SLACK_SIGNING_SECRET ?? "",
  telegramBotToken: process.env.HALTWING_TELEGRAM_BOT_TOKEN ?? "",
  telegramChatId: process.env.HALTWING_TELEGRAM_CHAT_ID ?? "",
  controlPlaneWebhookUrl: process.env.HALTWING_WEBHOOK_URL ?? "",
  developerName: "",
  touchId: true,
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
      description: "Hold destructive SQL (DROP, TRUNCATE, ALTER that does more than add, unbounded DELETE) at the Airlock",
      toolPattern: `^(?!${TALKS}|${WRITES_FILE})`,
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
      id: "approve-sql-other",
      action: "require_approval",
      description: "Hold DROP VIEW, DROP USER, DROP ROLE and statements hidden behind a long comment, in tools that run SQL",
      toolPattern: SQL_TOOL,
      argPattern: OTHER_SQL,
      severity: "critical",
    },
    {
      id: "approve-sql-wide",
      action: "require_approval",
      description: "Hold a DELETE that picks rows by searching text (LIKE), and an UPDATE without a WHERE, in tools that run SQL",
      toolPattern: SQL_TOOL,
      argPattern: WIDE_SQL,
      severity: "high",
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
      id: "approve-wide-delete",
      action: "require_approval",
      description: "Hold commands that delete everything on the disk or in the home folder",
      toolPattern: ".*",
      argPattern: WIDE_DELETE,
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
      id: "approve-ssh-key-use",
      action: "require_approval",
      description: "Hold commands that log in with or make a private SSH key, or copy the .ssh folder",
      toolPattern: ".*",
      argPattern: `(${SSH_KEY_NAMED}|${SSH_FOLDER_COPIED})`,
      severity: "high",
    },
    {
      id: "approve-env-mention",
      action: "require_approval",
      description: "Require human approval when a call mentions a .env file, in case it is a way to read it. Messages, notes and the like may",
      toolPattern: `^(?!${TALKS}|${WRITES_FILE}|${ONLY_TEXT})`,
      argPattern: ENV_MENTION,
      severity: "medium",
    },
    {
      id: "approve-destructive-tool",
      action: "require_approval",
      description: "Hold tools whose name says they delete or switch off something important, such as a user, project or database",
      toolPattern: VITAL_DELETE,
      severity: "high",
    },
    {
      id: "approve-money-movement",
      action: "require_approval",
      description: "Require human approval for refunds, payouts, transfers, or billing mutations",
      toolPattern: `^(?!${ONLY_LISTS}).*(stripe|refund|payout|transfer|charge|invoice)`,
      severity: "high",
    },
    {
      id: "approve-bulk-outbound",
      action: "require_approval",
      description: "Require human approval before sending external emails or bulk messages",
      toolPattern: "(send_email|bulk_email|broadcast|send_sms)",
      severity: "medium",
    },
    {
      id: "approve-graphql-delete",
      action: "require_approval",
      description: "Hold GraphQL changes that delete or cancel something, or that go live in a shop",
      toolPattern: GRAPHQL,
      argPattern: GRAPHQL_LOSES,
      severity: "high",
    },
    {
      id: "approve-graphql-money",
      action: "require_approval",
      description: "Hold GraphQL changes that refund or take money",
      toolPattern: GRAPHQL,
      argPattern: GRAPHQL_MONEY,
      severity: "high",
    },
    {
      id: "approve-data-branch",
      action: "require_approval",
      description: "Hold deleting, resetting or merging a copy of a database",
      toolPattern: DATA_BRANCH,
      argPattern: r`"branch_?id"\s{0,5}:`,
      severity: "high",
    },
    {
      id: "approve-going-public",
      action: "require_approval",
      description: "Hold sharing a file with someone, and publishing something for everyone",
      toolPattern: GOES_PUBLIC,
      severity: "high",
    },
    {
      id: "approve-message-to-people",
      action: "require_approval",
      description: "Hold messages to an email address or a phone number, and replies to an email",
      toolPattern: MAIL_TOOL,
      argPattern: TO_PERSON,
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
  need(typeof config.developerName === "string" && config.developerName.length <= 60, "developerName must be text of up to 60 characters");
  need(typeof config.touchId === "boolean", "touchId must be true or false");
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
  // `init` writes these empty. That means not set, so it must not switch off what the environment sets.
  for (const key of ["slackWebhookUrl", "slackSigningSecret", "telegramBotToken", "telegramChatId"] as const) {
    if (raw[key] === "") config[key] = DEFAULT_CONFIG[key];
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
