import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { withFileLock } from "../util/file-lock.js";
import { isRunning } from "../util/process.js";

interface Hold {
  id: string;
  owner: string;
  pid: number;
  usd: number;
  at: number;
}

/** No answer takes this long. An older hold was left behind by something that went wrong. */
const MAX_AGE_MS = 60 * 60 * 1000;

export const ledgerFile = (auditLogPath: string) => {
  const full = path.resolve(auditLogPath);
  return path.join(path.dirname(full), ".haltwing", `${path.basename(full)}.reserved.json`);
};

/**
 * What requests that are still running may cost, shared by every proxy on one audit log. Without
 * it, requests sent at the same moment would each find the whole budget free.
 */
export class SpendLedger {
  private readonly owner = crypto.randomUUID();
  /** Our own holds. The file is only how the other proxies learn about them. */
  private readonly mine = new Map<string, Hold>();

  constructor(private readonly file: string) {}

  /**
   * Asks `fits` with the sum of all other holds, and holds `usd` if it agrees. No other proxy can get
   * in between. Throws if the hold can't be written down, and the request must then not be sent.
   */
  public hold(usd: number, fits: (heldUsd: number) => boolean): (() => void) | null {
    fs.mkdirSync(path.dirname(this.file), { recursive: true, mode: 0o700 });
    const hold: Hold = { id: crypto.randomUUID(), owner: this.owner, pid: process.pid, usd, at: Date.now() };
    const taken = withFileLock(this.file, () => {
      const others = this.read();
      const held = [...others, ...this.mine.values()].reduce((sum, h) => sum + h.usd, 0);
      if (!fits(held)) return false;
      this.write([...others, ...this.mine.values(), hold]);
      this.mine.set(hold.id, hold);
      return true;
    });
    if (!taken) return null;
    return () => {
      if (!this.mine.delete(hold.id)) return;
      try {
        withFileLock(this.file, () => this.write([...this.read(), ...this.mine.values()]));
      } catch (err) {
        // The other proxies count it until our next request. That is on the safe side.
        process.stderr.write(`[haltwing] Could not update ${this.file}: ${String(err)}\n`);
      }
    };
  }

  /** Holds of other proxies that are still running. */
  private read(): Hold[] {
    let text: string;
    try {
      text = fs.readFileSync(this.file, "utf8");
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
      throw err;
    }
    let value: unknown;
    try {
      value = JSON.parse(text);
    } catch {
      return []; // Every write replaces the whole file, so this is not one of ours.
    }
    const now = Date.now();
    return (Array.isArray(value) ? (value as Array<Hold | null>) : []).filter(
      (h): h is Hold =>
        typeof h === "object" && h !== null && typeof h.usd === "number" && h.usd >= 0 &&
        h.owner !== this.owner && Math.abs(now - h.at) < MAX_AGE_MS && Number.isInteger(h.pid) && isRunning(h.pid),
    );
  }

  private write(holds: Hold[]): void {
    const tmp = `${this.file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(holds), { mode: 0o600 });
    fs.renameSync(tmp, this.file);
  }
}
