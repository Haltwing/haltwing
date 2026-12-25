import { stringsIn } from "../util/json.js";
import type { PolicyAction, PolicyRule, RuleSeverity } from "../types.js";

export interface PolicyEvaluation {
  action: PolicyAction;
  matchedRule?: PolicyRule;
  redactedArgs: string;
}

const SECRET_PATTERNS: RegExp[] = [
  /(sk-[a-zA-Z0-9_-]{16,})/g,
  /(sk_live_[a-zA-Z0-9]{16,})/g,
  /(Bearer\s+[a-zA-Z0-9._-]{16,})/gi,
  // Without the lookbehind a long run of "eyJeyJ…" takes seconds, and blocks every other call.
  /((?<![a-zA-Z0-9_-])eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,})/g,
  /((?:password|passwd|secret|api_key|token)\s*[:=]\s*["']?)([^"'\s,}]+)/gi,
  /(gh[pousr]_[a-zA-Z0-9]{20,})/g,
  /(github_pat_[a-zA-Z0-9_]{20,})/g,
  /(xox[abeoprs]-[a-zA-Z0-9-]{10,})/g,
  /(AKIA[A-Z0-9]{16})/g,
];
const SECRET_KEY = /passw(or)?d|passphrase|secret|api[_-]?key|private[_-]?key|token|authorization|credential/i;

/** The patterns above miss `"password": "…"`, because of the quote between the name and the colon. */
const hideNamedSecrets = (key: string, value: unknown) =>
  typeof value === "string" && value && SECRET_KEY.test(key) ? "[REDACTED_SECRET]" : value;

export function redactSensitive(input: unknown): string {
  let raw = typeof input === "string" ? input : JSON.stringify(input ?? {}, hideNamedSecrets, 2);
  for (const regex of SECRET_PATTERNS) {
    raw = raw.replace(regex, (match, p1?: string) => {
      if (p1 && match.includes("=")) return `${p1}[REDACTED]`;
      if (p1 && match.includes(":")) return `${p1}[REDACTED]`;
      return "[REDACTED_SECRET]";
    });
  }
  return raw.length > 1500 ? raw.slice(0, 1500) + "\n...[truncated]" : raw;
}

const ACTION_PRIORITY: Record<PolicyAction, number> = {
  allow: 0,
  require_approval: 1,
  deny: 2,
};

const SEVERITY_PRIORITY: Record<RuleSeverity, number> = {
  low: 0,
  medium: 1,
  high: 2,
  critical: 3,
};

export class PolicyShield {
  private readonly compiled: Array<{
    rule: PolicyRule;
    toolRegex: RegExp;
    argRegex?: RegExp;
  }>;

  constructor(rules: PolicyRule[]) {
    this.compiled = rules.map((rule) => ({
      rule,
      toolRegex: new RegExp(rule.toolPattern, "i"),
      argRegex: rule.argPattern ? new RegExp(rule.argPattern, "i") : undefined,
    }));
  }

  public evaluate(toolName: string, args: unknown): PolicyEvaluation {
    const serializedArgs = typeof args === "string" ? args : JSON.stringify(args ?? {});
    const redactedArgs = redactSensitive(args);
    // In JSON a line break is the two characters \n, which \s doesn't match, and a string is
    // followed by a quote, which $ doesn't match. So test the plain strings too, each on its own
    // and in a row, because a command is often split into a list.
    const strings = stringsIn(args);
    const texts = [serializedArgs, ...strings, strings.join(" ")];

    let winningRule: PolicyRule | undefined;

    for (const { rule, toolRegex, argRegex } of this.compiled) {
      if (!toolRegex.test(toolName)) continue;
      if (argRegex && !texts.some((text) => argRegex.test(text))) continue;

      if (!winningRule) {
        winningRule = rule;
        continue;
      }

      const actionCmp = ACTION_PRIORITY[rule.action] - ACTION_PRIORITY[winningRule.action];
      if (actionCmp > 0) {
        winningRule = rule;
      } else if (
        actionCmp === 0 &&
        SEVERITY_PRIORITY[rule.severity] > SEVERITY_PRIORITY[winningRule.severity]
      ) {
        winningRule = rule;
      }
    }

    if (!winningRule) {
      return { action: "allow", redactedArgs };
    }

    return {
      action: winningRule.action,
      matchedRule: winningRule,
      redactedArgs,
    };
  }
}
