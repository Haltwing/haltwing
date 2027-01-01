import type { PolicyRule } from "../types.js";

/** How long a server may go without asking after a person said so. */
export const PASS_MS = 60 * 60_000;
/** How long one yes to a message covers more messages to the same people. */
export const SAME_PEOPLE_MS = 30 * 60_000;
/** Asking twice in this time is what makes the popup offer a pass. */
const OFTEN_MS = 10 * 60_000;
const MOST_KEPT = 50;

const MONEY = ["approve-money-movement", "approve-graphql-money"];
const MESSAGES = ["approve-bulk-outbound", "approve-message-to-people"];
/** What a message says. Everything else in the call, such as who gets it and what is attached, has to stay the same. */
const WORDS = /^(subject|body|text|html|html_?body|content|message)$/i;
const TO_MANY = /bulk|broadcast|batch/i;

/**
 * What a person already said yes to, so that they aren't asked again. In memory only: it ends with the app, and
 * with every reset of the kill switch. It only ever skips a question. What a rule refuses stays refused.
 */
export class Trust {
  private pass?: { from: number; until: number };
  private readonly people = new Map<string, number>();
  private asked: number[] = [];

  /** Until when this server doesn't ask, or null. A clock that was set back ends it too. */
  public passUntil(now = Date.now()): number | null {
    return this.pass && now >= this.pass.from && now < this.pass.until ? this.pass.until : null;
  }

  public givePass(now = Date.now()): number {
    this.pass = { from: now, until: now + PASS_MS };
    return this.pass.until;
  }

  public endPass(): boolean {
    const had = this.passUntil() !== null;
    this.pass = undefined;
    return had;
  }

  public forget(): void {
    this.pass = undefined;
    this.people.clear();
    this.asked = [];
  }

  /** Money always asks, and so does a rule of the project, because one person can't lift it for the others. */
  public canPass(rules: PolicyRule[]): boolean {
    return rules.length > 0 && rules.every((r) => r.action === "require_approval" && !MONEY.includes(r.id) && !r.fromTeam);
  }

  /** Why this call needs no question, in words for the log. Null if it does. */
  public covers(toolName: string, args: unknown, rules: PolicyRule[], now = Date.now()): string | null {
    if (!this.canPass(rules)) return null;
    if (this.passUntil(now) !== null) return "a person turned off asking for an hour";
    const key = sameMessage(toolName, args, rules);
    const at = key === null ? undefined : this.people.get(key);
    return at !== undefined && now >= at && now - at < SAME_PEOPLE_MS ? "a person approved a message to the same people" : null;
  }

  /** Someone approved this call. */
  public remember(toolName: string, args: unknown, rules: PolicyRule[], now = Date.now()): void {
    const key = this.canPass(rules) ? sameMessage(toolName, args, rules) : null;
    if (key === null) return;
    this.people.delete(key);
    this.people.set(key, now);
    if (this.people.size > MOST_KEPT) this.people.delete([...this.people.keys()][0]);
  }

  /** Notes that this server asks again. Returns whether it has been asking often. */
  public asksOften(now = Date.now()): boolean {
    this.asked = [...this.asked.filter((at) => at <= now && now - at < OFTEN_MS), now].slice(-MOST_KEPT);
    return this.asked.length > 1;
  }
}

/** The same for two messages that differ only in what they say. Null for anything but a message to people the call names. */
function sameMessage(toolName: string, args: unknown, rules: PolicyRule[]): string | null {
  if (!rules.every((r) => MESSAGES.includes(r.id)) || TO_MANY.test(toolName)) return null;
  if (typeof args !== "object" || args === null || Array.isArray(args)) return null;
  const rest = Object.entries(args).filter(([name]) => !WORDS.test(name)).sort(([a], [b]) => (a < b ? -1 : 1));
  const named = rest.some(([name, value]) => /^(to|recipients?|phone(_?number)?|e?mail)$/i.test(name) && value !== "" && value !== null && JSON.stringify(value) !== "[]");
  return named ? JSON.stringify([toolName, rest]) : null;
}
