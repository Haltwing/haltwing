import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { PendingApproval } from "../types.js";

/**
 * Proves that a person, not the agent, approved a call or lifted the kill switch.
 *
 * The passcode is stretched into an Ed25519 key. Only the public half is stored, so an agent
 * that can read this machine's files still can't approve its own calls. The console signs in
 * the browser and never sends the passcode, so a fake proxy has nothing to steal.
 */
export interface OperatorRecord {
  version: 1;
  salt: string;
  iterations: number;
  /** Raw 32-byte Ed25519 key, base64. */
  publicKey: string;
}

/** A signed statement that every kill up to `clearedAt` is lifted. */
export interface Clearance {
  clearedAt: string;
  signature: string;
  /** Set if a proxy signed it after a person said yes in its popup, instead of the operator with a passcode. */
  proxyKey?: string;
}

export const MIN_PASSCODE_LENGTH = 12;
const ITERATIONS = 600_000;
const PKCS8_ED25519 = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_ED25519 = Buffer.from("302a300506032b6570032100", "hex");
/** A proxy may first notice a kill in the instant between the clearance and the file's removal. */
const CLEARANCE_GRACE_MS = 2000;

export const haltwingHome = () => process.env.HALTWING_HOME || path.join(os.homedir(), ".haltwing");

function signingKey(passcode: string, salt: string, iterations: number): crypto.KeyObject {
  const seed = crypto.pbkdf2Sync(passcode.normalize("NFKC"), Buffer.from(salt, "base64"), iterations, 32, "sha256");
  return crypto.createPrivateKey({ key: Buffer.concat([PKCS8_ED25519, seed]), format: "der", type: "pkcs8" });
}

export const rawPublicKey = (key: crypto.KeyObject) =>
  crypto.createPublicKey(key).export({ format: "der", type: "spki" }).subarray(SPKI_ED25519.length).toString("base64");

export function createOperatorRecord(passcode: string): OperatorRecord {
  if (passcode.length < MIN_PASSCODE_LENGTH) {
    throw new Error(`Use at least ${MIN_PASSCODE_LENGTH} characters. Four random words work well.`);
  }
  const salt = crypto.randomBytes(16).toString("base64");
  return { version: 1, salt, iterations: ITERATIONS, publicKey: rawPublicKey(signingKey(passcode, salt, ITERATIONS)) };
}

export function saveOperatorRecord(file: string, record: OperatorRecord): void {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(record, null, 2) + "\n", { mode: 0o600 });
  fs.renameSync(tmp, file);
}

/** Signs on behalf of whoever typed the passcode. Null if it is the wrong one. */
export function unlockOperator(record: OperatorRecord, passcode: string): ((message: string) => string) | null {
  const key = signingKey(passcode, record.salt, record.iterations);
  if (rawPublicKey(key) !== record.publicKey) return null;
  return (message) => crypto.sign(null, Buffer.from(message, "utf8"), key).toString("base64");
}

/** Covers everything the operator was shown, so a signature can't be reused for another call. */
export const approvalMessage = (a: Pick<PendingApproval, "id" | "agentId" | "serverId" | "toolName" | "redactedArgs">) =>
  `haltwing-approve-v1\n${JSON.stringify([a.id, a.agentId, a.serverId, a.toolName, a.redactedArgs])}`;

export const resetMessage = (clearedAt: string) => `haltwing-reset-v1\n${clearedAt}`;

export function verifySignature(publicKey: string, message: string, signature: string): boolean {
  try {
    const key = crypto.createPublicKey({ key: Buffer.concat([SPKI_ED25519, Buffer.from(publicKey, "base64")]), format: "der", type: "spki" });
    return crypto.verify(null, Buffer.from(message, "utf8"), key, Buffer.from(signature, "base64"));
  } catch {
    return false;
  }
}

export class OperatorGate {
  private pinned?: OperatorRecord;
  public readonly file: string;
  private readonly touchId: boolean;
  private readonly byProxy: (message: string, clearance: Partial<Clearance>) => boolean;

  /** With `touchId`, a person can also reset without a passcode. Then `byProxy` tells which clearances to believe. */
  constructor(
    file: string,
    touchId = false,
    byProxy: (message: string, clearance: Partial<Clearance>) => boolean = () => false,
  ) {
    this.file = file;
    this.touchId = touchId;
    this.byProxy = byProxy;
    this.pinned = this.onDisk() ?? undefined;
  }

  /**
   * Kept for the life of the process once read, so swapping the file can't replace the operator
   * of a running proxy. Until one exists it is looked up each time, but not where Touch ID is on. Nobody
   * needs a passcode there, so one that turns up may be made by an agent, to approve with. It counts after a restart.
   */
  public record(): OperatorRecord | null {
    if (!this.pinned && !this.touchId) this.pinned = this.onDisk() ?? undefined;
    return this.pinned ?? null;
  }

  /** Whether the passcode was changed since. This process goes on expecting the old one. */
  public wasReplaced(): boolean {
    const now = this.pinned && this.onDisk();
    return Boolean(now && now.publicKey !== this.pinned?.publicKey);
  }

  private onDisk(): OperatorRecord | null {
    if (!this.file) return null;
    let raw: string;
    try {
      raw = fs.readFileSync(this.file, "utf8");
    } catch {
      return null;
    }
    try {
      const r = JSON.parse(raw) as OperatorRecord;
      if (
        r.version === 1 && typeof r.salt === "string" && Number.isInteger(r.iterations) &&
        Buffer.from(r.publicKey, "base64").length === 32
      ) {
        return r;
      }
    } catch {
      // Falls through: a damaged file counts as no operator, which refuses approvals.
    }
    return null;
  }

  public verify(message: string, signature: unknown): boolean {
    const record = this.record();
    return record !== null && typeof signature === "string" && verifySignature(record.publicKey, message, signature);
  }

  /** Whether `clearance` was signed by the operator, or by a proxy that asked for a finger, and is newer than a kill noticed at `killedAt`. */
  public clears(clearance: Partial<Clearance> | null, killedAt: number): boolean {
    if (typeof clearance?.clearedAt !== "string") return false;
    const at = Date.parse(clearance.clearedAt);
    // A kill dated in the future means the clock was set back since. Without this it could never be lifted.
    if (!(at + CLEARANCE_GRACE_MS >= Math.min(killedAt, Date.now()))) return false;
    const message = resetMessage(clearance.clearedAt);
    return clearance.proxyKey === undefined ? this.verify(message, clearance.signature) : this.touchId && this.byProxy(message, clearance);
  }
}
