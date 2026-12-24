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
  /(eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,})/g,
  /((?:password|passwd|secret|api_key|token)\s*[:=]\s*["']?)([^"'\s,}]+)/gi,
];

export function redactSensitive(input: unknown): string {
  let raw = typeof input === "string" ? input : JSON.stringify(input ?? {}, null, 2);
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

    let winningRule: PolicyRule | undefined;

    for (const { rule, toolRegex, argRegex } of this.compiled) {
      if (!toolRegex.test(toolName)) continue;
      if (argRegex && !argRegex.test(serializedArgs)) continue;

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
