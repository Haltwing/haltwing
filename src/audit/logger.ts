import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { AuditEntry } from "../types.js";
import { withFileLock } from "../util/file-lock.js";

const GENESIS_HASH = "0".repeat(64);
const DAY_MS = 24 * 60 * 60 * 1000;
const READ_BYTES = 8 * 1024 * 1024;

function computeEntryHash(payload: Omit<AuditEntry, "hash">): string {
  return crypto.createHash("sha256").update(JSON.stringify(payload)).digest("hex");
}

/**
 * Calls `onLine` for every complete line from byte `start`, and returns where the last one ended.
 * Reads in pieces, because a log that grew for months doesn't fit in one string.
 */
export function readLines(filePath: string, start: number, onLine: (line: string) => void): number {
  const fd = fs.openSync(filePath, "r");
  try {
    let at = start;
    let buf = Buffer.alloc(Math.min(READ_BYTES, Math.max(1, fs.fstatSync(fd).size - start)));
    for (;;) {
      const got = fs.readSync(fd, buf, 0, buf.length, at);
      const end = buf.subarray(0, got).lastIndexOf(0x0a) + 1;
      if (end === 0) {
        if (got < buf.length) return at;
        buf = Buffer.alloc(buf.length * 2); // One line longer than the buffer.
        continue;
      }
      for (const line of buf.toString("utf8", 0, end).split("\n")) {
        if (line.trim()) onLine(line);
      }
      at += end;
    }
  } finally {
    fs.closeSync(fd);
  }
}

/** A hand-edited log can hold anything. Only entries with the right shape are used. */
function isEntry(value: unknown): value is AuditEntry {
  const e = value as AuditEntry | null;
  return (
    typeof e === "object" && e !== null && Number.isSafeInteger(e.seq) && typeof e.hash === "string" &&
    typeof e.timestamp === "string" && typeof e.event === "string" && typeof e.decision === "string"
  );
}

/**
 * Appends to a hash-chained log that several proxies may share. Entries written by other
 * processes are read back before each append, so there is one chain, not one per process.
 */
export class AuditLogger {
  private readonly filePath: string;
  private readonly workspace: string;
  private readonly agentId: string;
  private seq = 0;
  private lastHash = GENESIS_HASH;
  private readonly recent: AuditEntry[] = [];
  private readonly spend: Array<{ ts: number; usd: number }> = [];
  /** Bytes of the file already reflected in the fields above. */
  private offset = 0;
  private lastWriteFailed = false;

  constructor(filePath: string, workspace: string, agentId: string) {
    this.filePath = filePath;
    this.workspace = workspace;
    this.agentId = agentId;
    this.sync();
  }

  /** Reads whatever was appended since the last call. Returns true if the file ends mid-line. */
  private sync(): boolean {
    const size = fs.statSync(this.filePath, { throwIfNoEntry: false })?.size ?? 0;
    if (size <= this.offset) {
      // If the file shrank or vanished, keep our last hash. The next entry then won't link
      // to what is left on disk, and verify-audit reports the gap.
      this.offset = size;
      return false;
    }
    this.offset = readLines(this.filePath, this.offset, (line) => {
      try {
        const entry = JSON.parse(line) as unknown;
        if (isEntry(entry)) this.remember(entry);
      } catch {
        // Leave intact so verifyAuditLog catches corruption explicitly
      }
    });
    return this.offset < size;
  }

  private remember(entry: AuditEntry): void {
    this.seq = entry.seq;
    this.lastHash = entry.hash;
    this.recent.push(entry);
    if (this.recent.length > 200) this.recent.shift();
    const usd = entry.details?.costUsd;
    const ts = Date.parse(entry.timestamp);
    if (typeof usd === "number" && usd > 0 && Number.isFinite(ts)) this.spend.push({ ts, usd });
  }

  /** Throws if the entry can't be written. Whatever it was going to allow must then not happen. */
  public log(
    event: AuditEntry["event"],
    decision: AuditEntry["decision"],
    details: Record<string, unknown>,
  ): AuditEntry {
    this.lastWriteFailed = true;
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    const written = withFileLock(this.filePath, () => {
      const endsMidLine = this.sync();
      const base: Omit<AuditEntry, "hash"> = {
        seq: this.seq + 1,
        timestamp: new Date().toISOString(),
        workspace: this.workspace,
        agentId: this.agentId,
        event,
        decision,
        details,
        prevHash: this.lastHash,
      };
      const entry: AuditEntry = { ...base, hash: computeEntryHash(base) };
      this.append(`${endsMidLine ? "\n" : ""}${JSON.stringify(entry)}\n`);
      this.offset = fs.statSync(this.filePath).size;
      this.remember(entry);
      return entry;
    });
    this.lastWriteFailed = false;
    return written;
  }

  /** On a full disk only part of a line may fit, which would break the chain. Takes it back out. */
  private append(text: string): void {
    const fd = fs.openSync(this.filePath, "a");
    const before = fs.fstatSync(fd).size;
    try {
      fs.writeFileSync(fd, text, "utf8");
    } catch (err) {
      fs.ftruncateSync(fd, before);
      throw err;
    } finally {
      fs.closeSync(fd);
    }
  }

  /** For entries that report a block, or something that already happened: never throws. */
  public tryLog(...entry: Parameters<AuditLogger["log"]>): void {
    try {
      this.log(...entry);
    } catch (err) {
      process.stderr.write(`[haltwing] Could not write the audit log, so nothing will be allowed: ${String(err)}\n`);
    }
  }

  /** For work that is only logged once it is done. Throws if that is bound to fail. */
  public ensureWritable(): void {
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    fs.accessSync(path.dirname(this.filePath), fs.constants.W_OK);
    if (fs.existsSync(this.filePath)) fs.accessSync(this.filePath, fs.constants.W_OK);
    if (!this.lastWriteFailed) return;
    const probe = `${this.filePath}.${process.pid}.probe`;
    try {
      fs.writeFileSync(probe, "x".repeat(4096));
    } finally {
      fs.rmSync(probe, { force: true });
    }
    this.lastWriteFailed = false;
  }

  /** LLM spend recorded in this log since `sinceMs`, by any proxy that writes to it. */
  public spendSince(sinceMs: number): number {
    this.sync();
    while (this.spend.length > 0 && this.spend[0].ts < Date.now() - DAY_MS) this.spend.shift();
    const total = this.spend.reduce((sum, s) => (s.ts >= sinceMs ? sum + s.usd : sum), 0);
    return Number(total.toFixed(6));
  }

  /** When the spend of the last `windowMs` will be below `usd`, if nothing more is spent. */
  public spendFallsBelow(usd: number, windowMs: number): number {
    const now = Date.now();
    let left = this.spendSince(now - windowMs);
    let at = now;
    for (const s of this.spend) {
      if (left < usd) break;
      if (s.ts < now - windowMs) continue;
      left -= s.usd;
      at = s.ts + windowMs;
    }
    return at;
  }

  public getRecent(limit = 50): AuditEntry[] {
    this.sync();
    return this.recent.slice(-limit).reverse();
  }
}

export function verifyAuditLog(filePath: string): {
  valid: boolean;
  totalEntries: number;
  error?: string;
} {
  if (!fs.existsSync(filePath)) {
    // Someone may have deleted it, so this can't count as fine.
    return { valid: false, totalEntries: 0, error: `No audit log at ${filePath}` };
  }
  let expectedPrev = GENESIS_HASH;
  let count = 0;
  let error: string | undefined;
  const check = (line: string): void => {
    if (error) return;
    const at = count + 1;
    let entry: AuditEntry | null;
    try {
      entry = JSON.parse(line) as AuditEntry | null;
    } catch {
      error = `Corrupted JSON at line ${at}`;
      return;
    }
    if (entry?.prevHash !== expectedPrev) {
      error = `Hash chain broken at seq=${entry?.seq} (line ${at})`;
      return;
    }
    const { hash, ...rest } = entry;
    if (computeEntryHash(rest) !== hash) {
      error = `Tampered entry detected at seq=${entry.seq} (line ${at})`;
      return;
    }
    expectedPrev = hash;
    count++;
  };
  const end = readLines(filePath, 0, check);
  // Text after the last newline: an entry that was cut off, or a final newline someone removed.
  const rest = Buffer.alloc(fs.statSync(filePath).size - end);
  const fd = fs.openSync(filePath, "r");
  fs.readSync(fd, rest, 0, rest.length, end);
  fs.closeSync(fd);
  if (rest.toString("utf8").trim()) check(rest.toString("utf8"));
  if (!error && count === 0) error = `The audit log at ${filePath} is empty`;
  return error ? { valid: false, totalEntries: count, error } : { valid: true, totalEntries: count };
}
