import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { AuditEntry } from "../types.js";
import { withFileLock } from "../util/file-lock.js";

const GENESIS_HASH = "0".repeat(64);
const DAY_MS = 24 * 60 * 60 * 1000;

function computeEntryHash(payload: Omit<AuditEntry, "hash">): string {
  return crypto.createHash("sha256").update(JSON.stringify(payload)).digest("hex");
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
    const buf = Buffer.alloc(size - this.offset);
    const fd = fs.openSync(this.filePath, "r");
    try {
      fs.readSync(fd, buf, 0, buf.length, this.offset);
    } finally {
      fs.closeSync(fd);
    }
    const end = buf.lastIndexOf(0x0a) + 1;
    for (const line of buf.toString("utf8", 0, end).split("\n")) {
      if (!line.trim()) continue;
      try {
        this.remember(JSON.parse(line) as AuditEntry);
      } catch {
        // Leave intact so verifyAuditLog catches corruption explicitly
      }
    }
    this.offset += end;
    return end < buf.length;
  }

  private remember(entry: AuditEntry): void {
    this.seq = entry.seq;
    this.lastHash = entry.hash;
    this.recent.push(entry);
    if (this.recent.length > 200) this.recent.shift();
    const usd = entry.details?.costUsd;
    if (typeof usd === "number" && usd > 0) this.spend.push({ ts: Date.parse(entry.timestamp), usd });
  }

  public log(
    event: AuditEntry["event"],
    decision: AuditEntry["decision"],
    details: Record<string, unknown>,
  ): AuditEntry {
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    return withFileLock(this.filePath, () => {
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
      fs.appendFileSync(this.filePath, `${endsMidLine ? "\n" : ""}${JSON.stringify(entry)}\n`, "utf8");
      this.offset = fs.statSync(this.filePath).size;
      this.remember(entry);
      return entry;
    });
  }

  /** LLM spend recorded in this log since `sinceMs`, by any proxy that writes to it. */
  public spendSince(sinceMs: number): number {
    this.sync();
    while (this.spend.length > 0 && this.spend[0].ts < Date.now() - DAY_MS) this.spend.shift();
    const total = this.spend.reduce((sum, s) => (s.ts >= sinceMs ? sum + s.usd : sum), 0);
    return Number(total.toFixed(6));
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
    return { valid: true, totalEntries: 0 };
  }
  const lines = fs
    .readFileSync(filePath, "utf8")
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean);

  let expectedPrev = GENESIS_HASH;
  for (let i = 0; i < lines.length; i++) {
    let entry: AuditEntry;
    try {
      entry = JSON.parse(lines[i]) as AuditEntry;
    } catch {
      return { valid: false, totalEntries: i, error: `Corrupted JSON at line ${i + 1}` };
    }
    if (entry.prevHash !== expectedPrev) {
      return {
        valid: false,
        totalEntries: i,
        error: `Hash chain broken at seq=${entry.seq} (line ${i + 1})`,
      };
    }
    const { hash, ...rest } = entry;
    const recomputed = computeEntryHash(rest);
    if (recomputed !== hash) {
      return {
        valid: false,
        totalEntries: i,
        error: `Tampered entry detected at seq=${entry.seq} (line ${i + 1})`,
      };
    }
    expectedPrev = hash;
  }
  return { valid: true, totalEntries: lines.length };
}
