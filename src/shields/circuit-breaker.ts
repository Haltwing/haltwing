import crypto from "node:crypto";
import fs from "node:fs";
import type { CircuitBreakerConfig } from "../types.js";
import type { Clearance, OperatorGate } from "./operator.js";

interface TimestampedCost {
  ts: number;
  usd: number;
}

export interface CircuitCheckResult {
  allowed: boolean;
  reason?: string;
  code?: "KILLSWITCH_ACTIVE" | "SPEND_HOURLY_EXCEEDED" | "SPEND_DAILY_EXCEEDED" | "LOOP_DETECTED" | "ERROR_STORM";
  stats: CircuitStats;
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

// Per 1M tokens (USD) - conservative estimates for real-time circuit breaking
const MODEL_PRICING_PER_M: Record<string, { input: number; output: number }> = {
  "gpt-4o": { input: 2.5, output: 10.0 },
  "gpt-4o-mini": { input: 0.15, output: 0.6 },
  "gpt-4.1": { input: 2.0, output: 8.0 },
  "gpt-4.1-mini": { input: 0.4, output: 1.6 },
  "o3": { input: 10.0, output: 40.0 },
  "o4-mini": { input: 1.1, output: 4.4 },
  "claude-3-5-sonnet": { input: 3.0, output: 15.0 },
  "claude-sonnet-4": { input: 3.0, output: 15.0 },
  "claude-opus-4": { input: 15.0, output: 75.0 },
  "claude-3-5-haiku": { input: 0.8, output: 4.0 },
  "gemini-2.5-pro": { input: 1.25, output: 10.0 },
  "gemini-2.5-flash": { input: 0.15, output: 0.6 },
};

export function estimateLlmCostUsd(
  model: string,
  inputTokens: number,
  outputTokens: number,
): number {
  const normalized = model.toLowerCase();
  // The longest name wins, so that "gpt-4o-mini" isn't priced as "gpt-4o".
  const match = Object.entries(MODEL_PRICING_PER_M)
    .filter(([key]) => normalized.includes(key))
    .sort(([a], [b]) => b.length - a.length)[0];
  const pricing = match ? match[1] : { input: 3.0, output: 15.0 };
  return (inputTokens / 1_000_000) * pricing.input + (outputTokens / 1_000_000) * pricing.output;
}

export class CircuitBreakerShield {
  private readonly config: CircuitBreakerConfig;
  private readonly killSwitchFile: string;
  private readonly gate?: OperatorGate;
  private readonly sharedSpend?: (sinceMs: number) => number;
  private killed = false;
  private killReason?: string;
  /** Whether this kill is backed by the file, so that removing the file lifts it. */
  private killOnDisk = false;
  private killedAt = 0;
  private readonly spendLog: TimestampedCost[] = [];
  /** Estimated cost of requests that were let through but haven't been answered yet. */
  private inFlightUsd = 0;
  private readonly callFingerprints: Map<string, number[]> = new Map();
  private readonly errorTimestamps: number[] = [];
  private totalBlocked = 0;
  private totalAllowed = 0;

  /**
   * With a gate, a kill is only lifted by a clearance the operator signed. `sharedSpend` returns
   * what every proxy on this config spent, so that the caps cover all of them and survive a restart.
   */
  constructor(
    config: CircuitBreakerConfig,
    killSwitchFile: string,
    gate?: OperatorGate,
    sharedSpend?: (sinceMs: number) => number,
  ) {
    this.config = config;
    this.killSwitchFile = killSwitchFile;
    this.gate = gate;
    this.sharedSpend = sharedSpend;
  }

  /** Only a missing file means "not killed". One that can't be checked, for any other reason, stops everything. */
  private killFileExists(): boolean {
    if (!this.killSwitchFile) return false;
    try {
      fs.statSync(this.killSwitchFile);
      return true;
    } catch (err) {
      return !["ENOENT", "ENOTDIR"].includes((err as NodeJS.ErrnoException).code ?? "");
    }
  }

  public isKillSwitchEngaged(): boolean {
    if (this.killFileExists()) {
      if (!this.killed) {
        this.killed = true;
        this.killedAt = Date.now();
        this.killReason = this.readKillReason();
      }
      this.killOnDisk = true;
    } else if (this.killed && this.killOnDisk) {
      // `haltwing reset`, or a reset in another proxy, removed the file. So could an agent,
      // so without the operator's signature the file goes back.
      if (!this.gate || this.gate.clears(this.readClearance(), this.killedAt)) this.clearTrip();
      else this.writeKillFile();
    }
    return this.killed;
  }

  private readKillReason(): string {
    try {
      const { reason } = JSON.parse(fs.readFileSync(this.killSwitchFile, "utf8")) as { reason?: unknown };
      if (typeof reason === "string" && reason) return reason;
    } catch {
      // Created by hand, for example with `touch`
    }
    return `Kill switch file present (${this.killSwitchFile})`;
  }

  private get clearanceFile(): string {
    return `${this.killSwitchFile}.cleared`;
  }

  private readClearance(): Partial<Clearance> | null {
    try {
      return JSON.parse(fs.readFileSync(this.clearanceFile, "utf8")) as Partial<Clearance>;
    } catch {
      return null;
    }
  }

  private writeKillFile(): void {
    try {
      fs.writeFileSync(
        this.killSwitchFile,
        JSON.stringify({ killedAt: new Date(this.killedAt).toISOString(), reason: this.killReason }, null, 2) + "\n",
        "utf8",
      );
      this.killOnDisk = true;
    } catch (err) {
      // This proxy still stops. Only the other ones don't hear about it.
      process.stderr.write(`[haltwing] Could not write ${this.killSwitchFile}: ${String(err)}\n`);
    }
  }

  private clearTrip(): void {
    this.killed = false;
    this.killOnDisk = false;
    this.killReason = undefined;
    this.errorTimestamps.length = 0;
    this.callFingerprints.clear();
  }

  public engageKillSwitch(reason: string): void {
    this.killed = true;
    this.killReason = reason;
    this.killedAt = Date.now();
    if (this.killSwitchFile) this.writeKillFile();
  }

  /** Returns false, changing nothing, if there is a gate and it doesn't accept the clearance. */
  public resetKillSwitch(clearance?: Partial<Clearance>): boolean {
    if (this.gate) {
      this.isKillSwitchEngaged();
      if (!clearance || !this.gate.clears(clearance, this.killedAt)) return false;
      // Written before the kill file goes, so other proxies never see it missing without a reason.
      if (this.killSwitchFile) fs.writeFileSync(this.clearanceFile, JSON.stringify(clearance) + "\n", "utf8");
    }
    this.clearTrip();
    if (this.killSwitchFile) fs.rmSync(this.killSwitchFile, { force: true });
    return true;
  }

  private pruneWindows(now: number): void {
    const dayAgo = now - 24 * 60 * 60 * 1000;
    while (this.spendLog.length > 0 && this.spendLog[0].ts < dayAgo) {
      this.spendLog.shift();
    }
    const winStart = now - this.config.windowMs;
    while (this.errorTimestamps.length > 0 && this.errorTimestamps[0] < winStart) {
      this.errorTimestamps.shift();
    }
    // Dates in the future were taken before the clock was set back. They would never expire.
    while (this.errorTimestamps.length > 0 && this.errorTimestamps[this.errorTimestamps.length - 1] > now) {
      this.errorTimestamps.pop();
    }
    for (const [fp, timestamps] of this.callFingerprints.entries()) {
      const kept = timestamps.filter((t) => t >= winStart && t <= now);
      if (kept.length === 0) this.callFingerprints.delete(fp);
      else this.callFingerprints.set(fp, kept);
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
    const hourAgo = now - 60 * 60 * 1000;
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
      maxSpendHourUsd: this.config.maxSpendUsdPerHour,
      maxSpendDayUsd: this.config.maxSpendUsdPerDay,
      recentErrorCount: this.errorTimestamps.length,
      totalBlocked: this.totalBlocked,
      totalAllowed: this.totalAllowed,
    };
  }

  /**
   * Throws if the shared spend can't be read. The call must then not go ahead. Without
   * `watchForLoops`, asking for the same thing over and over is fine.
   */
  public checkBeforeCall(actionKey: string, payload: unknown, costUsd = 0, watchForLoops = true): CircuitCheckResult {
    const now = Date.now();
    this.pruneWindows(now);

    if (this.isKillSwitchEngaged()) {
      this.totalBlocked++;
      return {
        allowed: false,
        code: "KILLSWITCH_ACTIVE",
        reason: this.killReason ?? "Global Haltwing kill switch is active",
        stats: this.getStats(now),
      };
    }

    const projectedCostUsd = costUsd + this.inFlightUsd;
    const stats = this.getStats(now);
    if (this.sharedSpend) {
      stats.spendHourUsd = Math.max(stats.spendHourUsd, this.sharedSpend(now - 60 * 60 * 1000));
      stats.spendDayUsd = Math.max(stats.spendDayUsd, this.sharedSpend(now - 24 * 60 * 60 * 1000));
    }
    if (stats.spendHourUsd + projectedCostUsd > this.config.maxSpendUsdPerHour) {
      this.totalBlocked++;
      this.engageKillSwitch(
        `Hourly spend cap exceeded ($${(stats.spendHourUsd + projectedCostUsd).toFixed(4)} > $${this.config.maxSpendUsdPerHour.toFixed(2)})`,
      );
      return {
        allowed: false,
        code: "SPEND_HOURLY_EXCEEDED",
        reason: this.killReason,
        stats: this.getStats(now),
      };
    }

    if (stats.spendDayUsd + projectedCostUsd > this.config.maxSpendUsdPerDay) {
      this.totalBlocked++;
      this.engageKillSwitch(
        `Daily spend cap exceeded ($${(stats.spendDayUsd + projectedCostUsd).toFixed(4)} > $${this.config.maxSpendUsdPerDay.toFixed(2)})`,
      );
      return {
        allowed: false,
        code: "SPEND_DAILY_EXCEEDED",
        reason: this.killReason,
        stats: this.getStats(now),
      };
    }

    if (this.errorTimestamps.length >= this.config.maxErrorsInWindow) {
      this.totalBlocked++;
      this.engageKillSwitch(
        `Error/429 retry storm detected (${this.errorTimestamps.length} errors in ${Math.round(this.config.windowMs / 1000)}s)`,
      );
      return {
        allowed: false,
        code: "ERROR_STORM",
        reason: this.killReason,
        stats: this.getStats(now),
      };
    }

    if (!watchForLoops) {
      this.totalAllowed++;
      return { allowed: true, stats: this.getStats(now) };
    }
    const fp = crypto
      .createHash("sha256")
      .update(`${actionKey}:${JSON.stringify(payload ?? {})}`)
      .digest("hex");
    const history = this.callFingerprints.get(fp) ?? [];
    history.push(now);
    this.callFingerprints.set(fp, history);

    if (history.length > this.config.maxIdenticalCallsInWindow) {
      this.totalBlocked++;
      this.engageKillSwitch(
        `Recursive identical call loop detected on "${actionKey}" (${history.length} calls in ${Math.round(this.config.windowMs / 1000)}s)`,
      );
      return {
        allowed: false,
        code: "LOOP_DETECTED",
        reason: this.killReason,
        stats: this.getStats(now),
      };
    }

    this.totalAllowed++;
    return { allowed: true, stats: this.getStats(now) };
  }

  public recordSpend(usd: number, now = Date.now()): void {
    if (usd <= 0) return;
    this.spendLog.push({ ts: now, usd });
    this.pruneWindows(now);
  }

  public recordError(statusOrCode?: string | number, now = Date.now()): boolean {
    this.errorTimestamps.push(now);
    this.pruneWindows(now);
    if (this.errorTimestamps.length >= this.config.maxErrorsInWindow) {
      this.engageKillSwitch(
        `Upstream error/429 storm tripped circuit (${this.errorTimestamps.length} errors, last=${String(statusOrCode ?? "unknown")})`,
      );
      return true;
    }
    return false;
  }
}
