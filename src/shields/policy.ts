import crypto from "node:crypto";
import { stringsIn } from "../util/json.js";
import type { PolicyAction, PolicyRule, RuleSeverity } from "../types.js";

export interface PolicyEvaluation {
  action: PolicyAction;
  matchedRule?: PolicyRule;
  redactedArgs: string;
  /** The same without a cut, for someone who wants to read all of it. */
  wholeCall: string;
  /** Which parts of the call the rules matched, one line each, with secrets hidden. Empty if none did. */
  matches: string[];
  /** Every rule that holds or refuses the call, the deciding one first. */
  rules: PolicyRule[];
}

/** Rules that are added to a person's own. They can hold or refuse a call, and never let one through. */
export interface ExtraRules {
  match(toolNames: string[], texts: string[], args: unknown): ExtraMatch[];
}

export interface ExtraMatch {
  rule: PolicyRule;
  /** What it matched, to show. */
  lines: string[];
}

/** How many matches a person gets to read. The rest are counted. */
const MAX_SHOWN = 8;
const MAX_ARGS = 1500;

const SECRET_PATTERNS: RegExp[] = [
  /(sk-[a-zA-Z0-9_-]{16,})/g,
  /(sk_live_[a-zA-Z0-9]{16,})/g,
  /(Bearer\s+[a-zA-Z0-9._-]{16,})/gi,
  // Without the lookbehind a long run of "eyJeyJ…" takes seconds, and blocks every other call.
  /((?<![a-zA-Z0-9_-])eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,})/g,
  // In quotes it goes on to the closing one. Without, a semicolon ends it, or `token=1;DROP TABLE x` would be hidden whole.
  /((?:password|passwd|secret|api_key|token)\s*[:=]\s*["'])([^"'\s,}]+)/gi,
  /((?:password|passwd|secret|api_key|token)\s*[:=]\s*)([^"'\s,;}]+)/gi,
  /(gh[pousr]_[a-zA-Z0-9]{20,})/g,
  /(github_pat_[a-zA-Z0-9_]{20,})/g,
  /(xox[abeoprs]-[a-zA-Z0-9-]{10,})/g,
  /(AKIA[A-Z0-9]{16})/g,
];
const SECRET_KEY = /passw(or)?d|passphrase|secret|api[_-]?key|private[_-]?key|token|authorization|credential/i;

/** The patterns above miss `"password": "…"`, because of the quote between the name and the colon. */
export const hideNamedSecrets = (key: string, value: unknown) =>
  typeof value === "string" && value && SECRET_KEY.test(key) ? "[REDACTED_SECRET]" : value;

/** Characters that change what a person reads without being seen: text direction, zero width, control codes. */
const UNSEEN = /(?![\n\t])[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\u034F\u115F\u1160\u2800\u3164\uFFA0]|[\u{E0100}-\u{E01EF}]/gu;

/** Writes hidden characters out, as in \u202E. */
export const showHidden = (text: string) =>
  text.replace(UNSEEN, (c) => {
    const hex = c.codePointAt(0)!.toString(16).toUpperCase();
    return hex.length > 4 ? `\\u{${hex}}` : `\\u${hex.padStart(4, "0")}`;
  });

export const cutText = (text: string, max: number) =>
  text.length > max ? `${text.slice(0, max)}\n...[cut, ${text.length - max} more characters]` : text;

export const hideSecrets = (text: string) =>
  SECRET_PATTERNS.reduce(
    (out, regex) =>
      out.replace(regex, (match: string, p1?: string) =>
        p1 && (match.includes("=") || match.includes(":")) ? `${p1}[REDACTED]` : "[REDACTED_SECRET]",
      ),
    text,
  );

function redactWhole(input: unknown): string {
  const raw = typeof input === "string" ? input : JSON.stringify(input ?? {}, hideNamedSecrets, 2);
  return showHidden(hideSecrets(raw));
}

export const redactSensitive = (input: unknown) => cutText(redactWhole(input), MAX_ARGS);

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

  private readonly extra?: ExtraRules;

  constructor(rules: PolicyRule[], extra?: ExtraRules) {
    this.extra = extra;
    this.compiled = rules.map((rule) => ({
      rule,
      toolRegex: new RegExp(rule.toolPattern, "i"),
      argRegex: rule.argPattern ? new RegExp(rule.argPattern, "i") : undefined,
    }));
  }

  public evaluate(toolName: string, args: unknown): PolicyEvaluation {
    const serializedArgs = typeof args === "string" ? args : JSON.stringify(args ?? {});
    // Quoted even if it is one plain text, or its line breaks could imitate the lines that Haltwing adds.
    const wholeCall = redactWhole(typeof args === "string" ? JSON.stringify(args) : args);
    // In JSON a line break is the two characters \n, which \s doesn't match, and a string is
    // followed by a quote, which $ doesn't match. So test the plain strings too, each on its own
    // and in a row, because a command is often split into a list. Each stays on a line of its own,
    // or a path and the sentence after it would read as one long path.
    const strings = stringsIn(args);
    const texts = [serializedArgs, ...strings, strings.join("\n")];

    const names = [toolName, splitWords(toolName)];
    const matching = this.compiled.filter(
      ({ toolRegex, argRegex }) => names.some((name) => toolRegex.test(name)) && (!argRegex || texts.some((text) => argRegex.test(text))),
    );
    const extra = (this.extra?.match(names, texts, args) ?? []).filter((m) => m.rule.action !== "allow");
    // The strictest one decides. Between equals it's a person's own, then the most severe, then the first.
    const sorted = [...matching, ...extra].map((m) => m.rule).toSorted(
      (a, b) =>
        ACTION_PRIORITY[b.action] - ACTION_PRIORITY[a.action] ||
        Number(b.fromTeam !== true) - Number(a.fromTeam !== true) ||
        SEVERITY_PRIORITY[b.severity] - SEVERITY_PRIORITY[a.severity],
    );
    const [winner] = sorted;
    const action = winner?.action ?? "allow";
    const rules = sorted.filter((rule) => rule.action !== "allow");
    const matches =
      action === "allow" ? [] : [...this.describe(matching.filter((m) => m.rule.action !== "allow"), toolName, args), ...extra.flatMap((m) => m.lines)];
    return { action, matchedRule: winner, redactedArgs: cutText(wholeCall, MAX_ARGS), wholeCall, matches, rules };
  }

  /** Reads the whole call, so that what a rule caught can't hide in the part that is cut from the arguments. */
  private describe(matching: Array<{ rule: PolicyRule; argRegex?: RegExp }>, toolName: string, args: unknown): string[] {
    // Secrets go first, while they are still whole. What the rules matched is counted with them, so that
    // something that only looks like a secret can't keep a match out of sight.
    const safe = JSON.parse(JSON.stringify(args ?? {}, hideNamedSecrets) ?? "null") as unknown;
    const [strings, safeStrings] = [stringsIn(args), stringsIn(safe).map(hideSecrets)];
    const readings = [
      { texts: strings, safe: safeStrings },
      { texts: [strings.join("\n")], safe: [safeStrings.join("\n")] },
      { texts: [JSON.stringify(args ?? {})], safe: [hideSecrets(JSON.stringify(safe))] },
    ];
    const lines: string[] = [];
    const notes: string[] = [];
    let found = 0;
    for (const { rule, argRegex } of matching) {
      if (!argRegex) {
        found++;
        lines.push(`[${rule.id}] the tool's name: ${cutLine(toolName, 100)}`);
        continue;
      }
      const results = readings
        .map((reading) => {
          const places = findPlaces(reading.safe, argRegex);
          // A placeholder can look like a name and so match by itself. That says nothing about what it replaced.
          const plain = places.filter((p) => !p.placeholder).length;
          return { places, hidden: Math.max(0, countMatches(reading.texts, argRegex) - plain) };
        })
        .sort((a, b) => b.places.length - a.places.length);
      // A command split into a list only matches once it is joined, and a field's name only in the JSON text. So
      // take the reading that finds the most, and before it whatever only the others find.
      const known = new Set(results[0].places.map((p) => p.text));
      const others = results.slice(1).flatMap((r) => r.places).filter(({ text }) => {
        // The same place with a bit more or less around it. Only a few are compared, because there can be thousands.
        if (known.has(text) || [...known].slice(0, 50).some((k) => k.includes(text) || text.includes(k))) return false;
        return known.add(text);
      });
      const places = [...others, ...results[0].places];
      const hidden = Math.max(...results.map((r) => r.hidden));
      found += places.length;
      lines.push(...places.slice(0, MAX_SHOWN).map(({ show }) => `[${rule.id}] ${show()}`));
      if (hidden > 0 || places.length === 0) {
        const more = places.length > 0 ? " more" : "";
        notes.push(
          hidden > 1
            ? `[${rule.id}] ${hidden}${more} places match, but are hidden here because they look like secrets`
            : `[${rule.id}] one${more} place matches, but is hidden here because it looks like a secret`,
        );
      }
    }
    const kept = lines.slice(0, MAX_SHOWN);
    if (found > kept.length) kept.push(`and ${found - kept.length} more places that aren't shown here`);
    return [...kept, ...notes];
  }
}

/** Puts a `_` between the words of `deleteUser` and `deleteDBCluster`, because patterns can't tell capitals apart. */
export const splitWords = (name: string) => name.replace(/([a-z0-9])([A-Z])/g, "$1_$2").replace(/([A-Z])([A-Z][a-z])/g, "$1_$2");

/** White space becomes one space, because a line break or 400 spaces can push the rest out of sight. */
export const cutLine = (text: string, max: number) => {
  const flat = showHidden(text.replace(/\s+/g, " "));
  return flat.length <= max ? flat : `${flat.slice(0, max - 60)} ...[${flat.length - max + 30} characters]... ${flat.slice(-30)}`;
};

const everyMatch = (text: string, regex: RegExp) => text.matchAll(new RegExp(regex.source, "gi"));

function countMatches(texts: string[], regex: RegExp): number {
  let total = 0;
  for (const text of texts) for (const _ of everyMatch(text, regex)) total++;
  return total;
}

/** Every match, in a form that is the same however the text was put together, and how to show it with its surroundings. */
function findPlaces(texts: string[], regex: RegExp): Array<{ text: string; placeholder: boolean; show: () => string }> {
  return texts.flatMap((text) =>
    [...everyMatch(text, regex)].map((match) => ({
      text: match[0].slice(0, 500).replace(/\W+/g, " ").trim().toLowerCase(),
      placeholder: match[0].includes("[REDACTED"),
      show: () => {
        const end = match.index + match[0].length;
        const [before, after] = [text.slice(Math.max(0, match.index - 4000), match.index), text.slice(end, end + 4000)].map((part) =>
          showHidden(part.replace(/\s+/g, " ")),
        );
        const cut = after.length > 60 || end + 4000 < text.length;
        return `${before.length > 40 ? "..." : ""}${before.slice(-40)}${cutLine(match[0], 120)}${after.slice(0, 60)}${cut ? "..." : ""}`.trim();
      },
    })),
  );
}

/** Lets the console check that the whole call it was given is the one this text is about. */
export const fingerprintOf = (wholeCall: string) => crypto.createHash("sha256").update(wholeCall).digest("hex").slice(0, 16);

/**
 * What a person decides on. All of it is signed with an approval, so what the rules matched comes first
 * and can't be swapped. If the arguments are cut, it ends with the fingerprint of all of them.
 */
export const heldText = ({ matches, redactedArgs, wholeCall }: Pick<PolicyEvaluation, "matches" | "redactedArgs" | "wholeCall">) =>
  `Matched:\n${matches.map((line) => `  ${line}`).join("\n")}\n\nArguments:\n${redactedArgs}` +
  (redactedArgs === wholeCall ? "" : `\n\nThis is only the start. Read all of it in the console before you approve. Fingerprint: ${fingerprintOf(wholeCall)}`);
