import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import type { TeamCaps } from "../team/file.js";
import type { CircuitBreakerConfig } from "../types.js";
import type { Clearance, OperatorGate } from "./operator.js";
import { noteOperatorKey } from "./running.js";
import type { SpendLedger } from "./spend-ledger.js";

interface TimestampedCost {
  ts: number;
  usd: number;
}

export interface CircuitCheckResult {
  allowed: boolean;
  reason?: string;
  code?: "KILLSWITCH_ACTIVE" | "SPEND_HOURLY_EXCEEDED" | "SPEND_DAILY_EXCEEDED" | "LOOP_DETECTED" | "SERVER_PAUSED";
  stats: CircuitStats;
  /** Ends the hold on the request's possible cost. Call it once the real cost is recorded. */
  release?: () => void;
  /** The request fits, or may go alone, once others that are still running are done. */
  roomLater?: boolean;
  /** When it makes sense to ask again. */
  retryAfterSeconds?: number;
}

/** One kill, as this proxy knows it. */
interface Kill {
  at: number;
  reason: string;
}

interface CallHistory {
  /** Every time this exact call was made. */
  times: number[];
  /** The latest ones in a row that look like a loop, because nothing new had happened since the time before. */
  repeats: number[];
  lastTurn: number;
  blockedUntil: number;
  blockedAttempts: number;
}

/** However much else happens in between, this many times the limit is a loop. A browser agent looks at its page after every click, once a second or so. */
const LOOP_CEILING = 24;
/** Each pause for errors is twice as long as the one before, up to this many windows. */
const LONGEST_PAUSE = 5;
const HOUR_MS = 60 * 60 * 1000;
/** Up to this part of a cap one request may go ahead alone, whatever it could cost. From there on, the budget counts as used up. */
const NEARLY_SPENT = 0.9;
const ROOM_WAIT_MS = 30_000;
const ROOM_POLL_MS = 200;
const WATCH_MS = 1000;

export const RESET_HINT = "To let agents run again, a person runs: npx haltwing reset";

/** The kill switch files a person's `haltwing kill` also wrote, named in the file itself. */
export function readKillFile(file: string): { reason?: string; killedAt?: string; also: string[] } | null {
  let text: string;
  try {
    text = fs.readFileSync(file, "utf8");
  } catch {
    return null;
  }
  try {
    const { reason, killedAt, also } = JSON.parse(text) as Record<string, unknown>;
    return {
      reason: typeof reason === "string" && reason ? reason : undefined,
      killedAt: typeof killedAt === "string" ? killedAt : undefined,
      also: Array.isArray(also) ? also.filter((f): f is string => typeof f === "string" && path.isAbsolute(f)) : [],
    };
  } catch {
    return { also: [] }; // Created by hand, for example with `touch`
  }
}

/** Never in the future, or no reset could follow it. */
function writtenAt(file: string): number {
  try {
    return Math.min(Date.now(), Math.floor(fs.statSync(file).mtimeMs));
  } catch {
    return 0;
  }
}

export function writeKillFile(file: string, kill: Kill, also?: string[]): void {
  const content = { killedAt: new Date(kill.at).toISOString(), reason: kill.reason, ...(also && { also }) };
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  // An earlier reset has nothing to say about this kill.
  fs.rmSync(`${file}.cleared`, { force: true });
  fs.writeFileSync(file, JSON.stringify(content, null, 2) + "\n", "utf8");
}

/**
 * For after a reset: says so if a cap is still used up, and when it won't be. Null if there is room. A reset lifts the kill switch, but what was spent stays spent.
 */
export function usedUpCap(
  { maxSpendUsdPerHour, maxSpendUsdPerDay }: CircuitBreakerConfig,
  log: { spendSince(sinceMs: number): number; spendFallsBelow(usd: number, windowMs: number): number },
): string | null {
  for (const [name, cap, setting, ms] of [
    ["daily", maxSpendUsdPerDay, "maxSpendUsdPerDay", 24 * HOUR_MS], ["hourly", maxSpendUsdPerHour, "maxSpendUsdPerHour", HOUR_MS],
  ] as const) {
    const spent = log.spendSince(Date.now() - ms);
    if (spent < NEARLY_SPENT * cap) continue;
    const free = new Date(log.spendFallsBelow(NEARLY_SPENT * cap, ms)).toLocaleString("en", { weekday: "short", hour: "2-digit", minute: "2-digit" });
    return (
      `$${spent.toFixed(2)} of the ${name} cap of $${cap.toFixed(2)} is still used up, so ` +
      `${spent >= cap ? "the next model request turns it back on" : "only small model requests still fit, and passing the cap turns it back on"}. ` +
      `Wait until ${free}, or raise ${setting} and restart llm-proxy. Tool calls work again now.`
    );
  }
  return null;
}

export interface CircuitStats {
  killed: boolean;
  killReason?: string;
  spendHourUsd: number;
  spendDayUsd: number;
  maxSpendHourUsd: number;
  maxSpendDayUsd: number;
  recentErrorCount: number;
  totalBlocked: number;
  totalAllowed: number;
}

/**
 * The other files that `haltwing kill` wrote along with this one. An agent can edit the list, so
 * only files that hold a kill count, and a reset never touches anything else.
 */
export const killFilesNamedIn = (file: string): string[] =>
  (readKillFile(file)?.also ?? []).filter((other) => readKillFile(other)?.killedAt !== undefined);

/** The clearance is written first, so other proxies never see the kill file missing without a reason. */
export function clearKillFile(file: string, clearance?: Partial<Clearance>): void {
  if (clearance) fs.writeFileSync(`${file}.cleared`, JSON.stringify(clearance) + "\n", "utf8");
  fs.rmSync(file, { force: true });
}

export class CircuitBreakerShield {
  private readonly config: CircuitBreakerConfig;
  private readonly killSwitchFile: string;
  private readonly gate?: OperatorGate;
  private readonly sharedSpend?: (sinceMs: number) => number;
  private readonly ledger?: SpendLedger;
  private readonly teamCaps: TeamCaps;
  /** Any of these files stops this proxy. */
  private readonly watched: string[];
  /** The ones that were seen, so that removing them is noticed. */
  private readonly onDisk = new Map<string, Kill>();
  /** A kill that no file backs. Only a reset in this proxy lifts it. */
  private inMemory?: Kill;
  private readonly spendLog: TimestampedCost[] = [];
  /** Possible cost of requests that haven't been answered yet, for a breaker without a ledger. */
  private inFlightUsd = 0;
  private readonly calls = new Map<string, CallHistory>();
  private turn = 0;
  /** When a call was last made that hadn't been made in this window before. */
  private lastNewTurn = 0;
  private readonly errorTimestamps: number[] = [];
  private readonly failureTimestamps: number[] = [];
  private pausedUntil = 0;
  private pauseReason = "";
  /** Until then, another storm of errors belongs to the one before, and pauses for longer. */
  private stormUntil = 0;
  private stormsInARow = 0;
  private totalBlocked = 0;
  private totalAllowed = 0;

  /**
   * With a gate, a kill is only lifted by a clearance the operator signed. `sharedSpend` returns
   * what every proxy on this config spent, so that the caps cover all of them and survive a restart.
   * `alsoWatch` is a second kill switch file, and `ledger` shares the cost of requests under way.
   * `teamCaps` count beside the ones in `config`, so they can't raise them.
   */
  constructor(
    config: CircuitBreakerConfig,
    killSwitchFile: string,
    gate?: OperatorGate,
    sharedSpend?: (sinceMs: number) => number,
    { alsoWatch, ledger, teamCaps }: { alsoWatch?: string; ledger?: SpendLedger; teamCaps?: TeamCaps } = {},
  ) {
    this.config = config;
    this.killSwitchFile = killSwitchFile && path.resolve(killSwitchFile);
    this.gate = gate;
    this.sharedSpend = sharedSpend;
    this.ledger = ledger;
    this.teamCaps = teamCaps ?? {};
    this.watched = [...new Set([this.killSwitchFile, alsoWatch && path.resolve(alsoWatch)])].filter((f): f is string => Boolean(f));
  }

  /** Where a kill of this proxy is written down. Empty if nowhere. */
  public get file(): string {
    return this.killSwitchFile;
  }

  public get limits(): CircuitBreakerConfig {
    return this.config;
  }

  /**
   * Looks at the kill switch every second. Without it, a kill that comes and goes while no call is made
   * would never be noticed. Returns how to stop looking.
   */
  public watch(): () => void {
    const look = () => {
      this.isKillSwitchEngaged();
      noteOperatorKey(this.gate?.record()?.publicKey);
    };
    look();
    const timer = setInterval(look, WATCH_MS);
    timer.unref();
    return () => clearInterval(timer);
  }

  /** Only a missing file means "not killed". One that can't be checked, for any other reason, stops everything. */
  private fileExists(file: string): boolean {
    try {
      fs.statSync(file);
      return true;
    } catch (err) {
      return !["ENOENT", "ENOTDIR"].includes((err as NodeJS.ErrnoException).code ?? "");
    }
  }

  public isKillSwitchEngaged(): boolean {
    const wasKilled = this.killed;
    for (const file of this.watched) {
      const known = this.onDisk.get(file);
      if (this.fileExists(file)) {
        if (!known) this.onDisk.set(file, { at: Date.now(), reason: readKillFile(file)?.reason ?? `Kill switch file present (${file})` });
        // Someone reset and killed again while this proxy wasn't looking. The old reset doesn't lift the new kill.
        else known.at = Math.max(known.at, writtenAt(file));
      } else if (known) {
        // `haltwing reset`, or a reset in another proxy, removed the file. So could an agent,
        // so without the operator's signature this config's file goes back.
        this.onDisk.delete(file);
        if (this.gate && !this.gate.clears(this.readClearance(file), known.at)) this.engage(known);
      }
    }
    if (wasKilled && !this.killed) this.forgetTrips();
    return this.killed;
  }

  private get killed(): boolean {
    return this.onDisk.size > 0 || this.inMemory !== undefined;
  }

  private get killReason(): string | undefined {
    return (this.onDisk.get(this.killSwitchFile) ?? this.inMemory ?? [...this.onDisk.values()][0])?.reason;
  }

  private readClearance(file: string): Partial<Clearance> | null {
    try {
      return JSON.parse(fs.readFileSync(`${file}.cleared`, "utf8")) as Partial<Clearance>;
    } catch {
      return null;
    }
  }

  private engage(kill: Kill): void {
    this.inMemory = kill;
    if (!this.killSwitchFile) return;
    try {
      writeKillFile(this.killSwitchFile, kill);
      this.onDisk.set(this.killSwitchFile, kill);
      this.inMemory = undefined;
    } catch (err) {
      // This proxy still stops. Only the other ones don't hear about it.
      process.stderr.write(`[haltwing] Could not write ${this.killSwitchFile}: ${String(err)}\n`);
    }
  }

  /** Called when a kill was lifted, here or elsewhere. */
  public onReset: () => void = () => {};

  private forgetTrips(): void {
    this.onReset();
    this.errorTimestamps.length = 0;
    this.failureTimestamps.length = 0;
    this.pausedUntil = 0;
    this.stormUntil = 0;
    this.stormsInARow = 0;
    this.calls.clear();
  }

  public engageKillSwitch(reason: string): void {
    this.engage({ at: Date.now(), reason });
  }

  /** Returns false, changing nothing, if there is a gate and it doesn't accept the clearance. */
  public resetKillSwitch(clearance?: Partial<Clearance>): boolean {
    this.isKillSwitchEngaged();
    if (this.gate) {
      const kills = [...this.onDisk.values(), ...(this.inMemory ? [this.inMemory] : [])];
      const newest = Math.max(0, ...kills.map((k) => k.at));
      if (!clearance || !this.gate.clears(clearance, newest)) return false;
    }
    const seen = [this.killSwitchFile, ...this.onDisk.keys()].filter(Boolean);
    // The one that names the others goes last, so that a reset that fails halfway can be repeated.
    const files = new Set([...seen.flatMap(killFilesNamedIn), ...seen]);
    for (const file of files) clearKillFile(file, this.gate && clearance);
    this.onDisk.clear();
    this.inMemory = undefined;
    this.forgetTrips();
    return true;
  }

  private pruneWindows(now: number): void {
    const dayAgo = now - 24 * HOUR_MS;
    while (this.spendLog.length > 0 && this.spendLog[0].ts < dayAgo) {
      this.spendLog.shift();
    }
    const { windowMs } = this.config;
    // Dates in the future were taken before the clock was set back. They would never expire.
    const current = (times: number[]) => times.filter((t) => t >= now - windowMs && t <= now);
    for (const times of [this.errorTimestamps, this.failureTimestamps]) times.splice(0, times.length, ...current(times));
    if (this.pausedUntil > now + LONGEST_PAUSE * windowMs) this.pausedUntil = 0;
    for (const [key, call] of this.calls) {
      if (call.blockedUntil > now && call.blockedUntil <= now + windowMs) continue;
      call.times = current(call.times);
      call.repeats = current(call.repeats);
      if (call.blockedUntil > 0 || call.times.length === 0) this.calls.delete(key);
    }
  }

  /** Counts a request against the caps until its real cost is known. Returns how to stop counting it. */
  public reserve(usd: number): () => void {
    this.inFlightUsd += usd;
    let held = true;
    return () => {
      if (held) this.inFlightUsd -= usd;
      held = false;
    };
  }

  public getStats(now = Date.now()): CircuitStats {
    this.pruneWindows(now);
    const hourAgo = now - HOUR_MS;
    let spendHourUsd = 0;
    let spendDayUsd = 0;
    for (const entry of this.spendLog) {
      spendDayUsd += entry.usd;
      if (entry.ts >= hourAgo) spendHourUsd += entry.usd;
    }
    return {
      killed: this.isKillSwitchEngaged(),
      killReason: this.killReason,
      spendHourUsd: Number(spendHourUsd.toFixed(6)),
      spendDayUsd: Number(spendDayUsd.toFixed(6)),
      maxSpendHourUsd: Math.min(this.config.maxSpendUsdPerHour, this.teamCaps.maxSpendUsdPerHour ?? Infinity),
      maxSpendDayUsd: Math.min(this.config.maxSpendUsdPerDay, this.teamCaps.maxSpendUsdPerDay ?? Infinity),
      recentErrorCount: this.errorTimestamps.length + this.failureTimestamps.length,
      totalBlocked: this.totalBlocked,
      totalAllowed: this.totalAllowed,
    };
  }

  private budgets(now: number) {
    const { spendHourUsd, spendDayUsd } = this.getStats(now);
    const spent = (own: number, ms: number) => Math.max(own, this.sharedSpend?.(now - ms) ?? 0);
    const { maxSpendUsdPerHour, maxSpendUsdPerDay } = this.config;
    const own = [
      { code: "SPEND_HOURLY_EXCEEDED", name: "hourly", cap: maxSpendUsdPerHour, setting: "maxSpendUsdPerHour", spent: spent(spendHourUsd, HOUR_MS), team: false },
      { code: "SPEND_DAILY_EXCEEDED", name: "daily", cap: maxSpendUsdPerDay, setting: "maxSpendUsdPerDay", spent: spent(spendDayUsd, 24 * HOUR_MS), team: false },
    ] as const;
    // A person's own caps come first, so what happens at those stays the same.
    const team = own.flatMap((budget) => {
      const cap = this.teamCaps[budget.setting];
      return cap !== undefined && cap < budget.cap ? [{ ...budget, cap, team: true, setting: `${budget.setting} in this project's .haltwing/config.json` }] : [];
    });
    return [...own, ...team];
  }

  /**
   * Throws if the shared spend can't be read. The call must then not go ahead. Without
   * `watchForLoops`, asking for the same thing over and over is fine. `costUsd` is what the call
   * costs at least, and `possibleUsd` at most: that much is held until `release` is called.
   */
  public checkBeforeCall(actionKey: string, payload: unknown, costUsd = 0, watchForLoops = true, possibleUsd = costUsd): CircuitCheckResult {
    return this.firstCheck(actionKey, payload, costUsd, watchForLoops, possibleUsd);
  }

  /** Counts one call for the console, once it is known how it ended. A call that is allowed here can still be held and denied. */
  public countOutcome(ran: boolean): void {
    if (ran) this.totalAllowed++;
    else this.totalBlocked++;
  }

  /**
   * The same, but if only requests that are still running are in the way, it waits a while for them.
   * If `signal` aborts meanwhile, nothing is held, and the refusal is nobody's to read.
   */
  public async checkWhenRoom(
    actionKey: string, payload: unknown, costUsd: number, watchForLoops: boolean, possibleUsd: number, signal: AbortSignal, waitMs = ROOM_WAIT_MS,
  ): Promise<CircuitCheckResult> {
    let check = this.firstCheck(actionKey, payload, costUsd, watchForLoops, possibleUsd);
    const end = performance.now() + waitMs;
    while (check.roomLater && !signal.aborted && performance.now() < end) {
      await sleep(ROOM_POLL_MS);
      if (signal.aborted) break;
      // A kill, a pause or a spent budget may have come up since.
      check = this.stopped(costUsd) ?? this.takeRoom(possibleUsd, costUsd);
    }
    return check;
  }

  private refusal(code: CircuitCheckResult["code"], reason: string, more: Partial<CircuitCheckResult> = {}): CircuitCheckResult {
    return { allowed: false, code, reason, stats: this.getStats(), ...more };
  }

  private firstCheck(actionKey: string, payload: unknown, costUsd: number, watchForLoops: boolean, possibleUsd: number): CircuitCheckResult {
    const stopped = this.stopped(costUsd);
    if (stopped) return stopped;
    if (watchForLoops) {
      const now = Date.now();
      const blockedUntil = this.countCall(`${actionKey}:${JSON.stringify(payload ?? {})}`, now);
      if (blockedUntil) {
        return this.refusal(
          "LOOP_DETECTED",
          `The same call to "${actionKey}" was repeated too often, so only that call is refused for ${secondsUntil(blockedUntil, now)}s. ` +
            "Other calls still work. Do something else instead of trying it again",
        );
      }
    }
    return this.takeRoom(possibleUsd, costUsd);
  }

  /** Whatever stops every call: the kill switch, a budget that is used up, or a pause. */
  private stopped(costUsd: number): CircuitCheckResult | null {
    const now = Date.now();
    this.pruneWindows(now);
    if (this.isKillSwitchEngaged()) return this.refusal("KILLSWITCH_ACTIVE", this.killReason ?? "Global Haltwing kill switch is active");

    // The budget is used up. If most of it is still there, only this one request is too big for it.
    // A tool call costs nothing. After a reset it must not turn the switch back on for what was spent before.
    for (const { code, name, cap, spent, team } of this.budgets(now)) {
      const total = spent + costUsd;
      if (costUsd <= 0 || total <= cap || spent < NEARLY_SPENT * cap) continue;
      const reason = `${name === "hourly" ? "Hourly" : "Daily"} spend cap ${team ? "in this project's team file " : ""}exceeded ($${total.toFixed(4)} > $${cap.toFixed(2)})`;
      // The kill switch stops other projects too, and a repository must not be able to do that.
      if (team) return this.refusal(code, `${reason}. Requests go through again when less was spent lately`);
      this.engageKillSwitch(reason);
      return this.refusal(code, reason);
    }
    if (this.pausedUntil <= now) return null;
    const seconds = secondsUntil(this.pausedUntil, now);
    return this.refusal("SERVER_PAUSED", `${this.pauseReason}. Trying again in ${seconds}s`, { retryAfterSeconds: seconds });
  }

  /**
   * Holds `usd` if it fits under every cap together with what was spent and what is held for others. One
   * request may also go when nothing else is held and a cap isn't nearly spent, or a dear model with a high
   * token limit could hardly be used, unless the prompt alone costs more than the whole cap. So a cap can be passed by one request at most, and never by several together.
   */
  private takeRoom(usd: number, atLeastUsd: number): CircuitCheckResult {
    if (usd <= 0) return { allowed: true, stats: this.getStats() };
    let refused: CircuitCheckResult | undefined;
    const fits = (otherUsd: number) => {
      const heldUsd = otherUsd + this.inFlightUsd;
      const alone = heldUsd < 1e-6;
      const budgets = this.budgets(Date.now());
      const mayGoAlone = ({ spent, cap }: { spent: number; cap: number }) => spent < NEARLY_SPENT * cap && atLeastUsd <= cap;
      const short = budgets.find((b) => b.spent + heldUsd + usd > b.cap && !(alone && mayGoAlone(b)));
      if (!short) return true;
      const { code, name, cap, spent, setting } = short;
      const roomLater = !alone && budgets.every((b) => b.spent + usd <= b.cap || mayGoAlone(b));
      refused = this.refusal(
        code,
        `This request could cost up to $${usd.toFixed(4)}. Of the ${name} cap of $${cap.toFixed(2)}, $${spent.toFixed(4)} is spent` +
          (alone ? "" : ` and $${heldUsd.toFixed(4)} is held for requests still running`) +
          `. Only this request was refused. ${roomLater ? "Try again when they are done" : "Lower its token limit, try later"}, or raise ${setting}`,
        { roomLater, ...(roomLater && { retryAfterSeconds: 10 }) },
      );
      return false;
    };
    const release = this.ledger ? this.ledger.hold(usd, fits) : fits(0) ? this.reserve(usd) : null;
    return release ? { allowed: true, stats: this.getStats(), release } : refused!;
  }

  /**
   * Returns until when this exact call is refused, or 0. Asking the same thing again after something
   * new was done is ordinary work: a click, a look at the page, another click. So something new starts the
   * count again. Two calls taking turns don't, because neither of them is new any more.
   */
  private countCall(call: string, now: number): number {
    const key = crypto.createHash("sha256").update(call).digest("hex");
    const { maxIdenticalCallsInWindow: max, windowMs } = this.config;
    const turn = ++this.turn;
    let history = this.calls.get(key);
    if (!history) {
      history = { times: [], repeats: [], lastTurn: 0, blockedUntil: 0, blockedAttempts: 0 };
      this.calls.set(key, history);
      this.lastNewTurn = turn;
    }
    if (history.blockedUntil > now) {
      // One that polls slowly gets through again. A loop that doesn't let up stays shut out.
      if (++history.blockedAttempts > 2 * max) history.blockedUntil = now + windowMs;
      return history.blockedUntil;
    }
    if (this.lastNewTurn > history.lastTurn) history.repeats = [];
    history.repeats.push(now);
    history.times.push(now);
    history.lastTurn = turn;
    if (history.repeats.length <= max && history.times.length <= LOOP_CEILING * max) return 0;
    history.blockedUntil = now + windowMs;
    return history.blockedUntil;
  }

  public recordSpend(usd: number, now = Date.now()): void {
    if (usd <= 0) return;
    this.spendLog.push({ ts: now, usd });
    this.pruneWindows(now);
  }

  /**
   * For a model API that refuses or breaks. Enough errors pause this proxy. If they go on right after
   * the pause, the next one is longer. It never needs a person: once the API works again, so does this. Returns what this error
   * set off, if anything.
   */
  public recordError(statusOrCode: string | number = "unknown", now = Date.now()): "SERVER_PAUSED" | null {
    // Answers to requests from before the pause. They say nothing about what comes after it.
    if (this.pausedUntil > now) return null;
    this.errorTimestamps.push(now);
    this.pruneWindows(now);
    const count = this.errorTimestamps.length;
    if (count < this.config.maxErrorsInWindow) return null;
    const { windowMs } = this.config;
    const what = `The model API keeps refusing or failing (${count} times in ${Math.round(windowMs / 1000)}s, last: ${statusOrCode})`;
    const goesOn = this.stormUntil > now && this.stormUntil <= now + (LONGEST_PAUSE + 1) * windowMs;
    this.stormsInARow = goesOn ? this.stormsInARow + 1 : 1;
    this.errorTimestamps.length = 0;
    this.pausedUntil = now + Math.min(LONGEST_PAUSE, 2 ** (this.stormsInARow - 1)) * windowMs;
    this.pauseReason = goesOn ? `${what}, also after a pause` : what;
    this.stormUntil = this.pausedUntil + windowMs;
    return "SERVER_PAUSED";
  }

  /** For a server that is down. Enough of them pause this proxy for a while, and nothing else. */
  public recordFailure(what: string, now = Date.now()): boolean {
    this.failureTimestamps.push(now);
    this.pruneWindows(now);
    if (this.failureTimestamps.length < this.config.maxErrorsInWindow) return false;
    this.failureTimestamps.length = 0;
    this.pausedUntil = now + this.config.windowMs;
    this.pauseReason = `${what} (${this.config.maxErrorsInWindow} times in ${Math.round(this.config.windowMs / 1000)}s)`;
    return true;
  }
}

const secondsUntil = (then: number, now: number) => Math.max(1, Math.ceil((then - now) / 1000));
