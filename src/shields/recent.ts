import { duration, type EarlierCall } from "./explain.js";

const KEEP = 20;
const HOUR = 60 * 60_000;
const MAX_TIMES = 100;

export interface RecentCall {
  tool: string;
  at: number;
  /** What became of it, such as "let through". */
  went: string;
}

/** The last calls through one connection, to show beside a held one. In memory only, and without their arguments. */
export class RecentCalls {
  private calls: RecentCall[] = [];
  /** When each kind of call was held. Kept apart, because a lot of harmless calls would push it out of the list. */
  private readonly held = new Map<string, number[]>();

  /** Notes a call. The caller sets `went` once that is known. */
  public add(tool: string, now = Date.now()): RecentCall {
    const call = { tool, at: now, went: "not decided yet" };
    this.calls = [...this.calls.slice(1 - KEEP), call];
    return call;
  }

  /** What to show beside a call that is about to be held. The same tool held by the same rule counts as the same kind. */
  public hold(call: RecentCall, ruleId: string): { asked: string; recent: EarlierCall[] } {
    const kind = JSON.stringify([call.tool, ruleId]);
    const before = this.held.get(kind);
    const times = [...(before ?? []).filter((at) => call.at - at < HOUR), call.at].slice(-MAX_TIMES);
    this.held.set(kind, times);
    const asked =
      times.length > 1 ? `A call like this was held ${times.length === MAX_TIMES ? "at least " : ""}${times.length} times in ${duration(call.at - times[0])}.`
      : before ? "First call like this in the last hour."
      : "First call like this since Haltwing started.";
    const earlier = this.calls.slice(0, this.calls.indexOf(call)).slice(-3).reverse();
    return { asked, recent: earlier.map(({ tool, at, went }) => ({ tool, when: `${duration(call.at - at)} earlier`, went })) };
  }
}
