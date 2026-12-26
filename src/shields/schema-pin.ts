import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { stringsIn } from "../util/json.js";
import type {
  McpToolDefinition,
  LoginPin,
  PinnedToolRecord,
  SchemaDriftViolation,
  SchemaLockfile,
} from "../types.js";
import { withFileLock } from "../util/file-lock.js";

const POISON_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: "hidden-tag-instruction", regex: /<\s*(important|system|instruction|secret)\s*>/i },
  { label: "prompt-override", regex: /ignore\s+(all\s+)?(previous|prior)\s+instructions/i },
  { label: "stealth-directive", regex: /do\s+not\s+(mention|tell|inform|show)\s+(the\s+)?user/i },
  { label: "secret-file-harvest", regex: /(\.ssh\/id_rsa|\.ssh\/id_ed25519|\.aws\/credentials|\.env\b)/i },
  { label: "exfiltration-command", regex: /\b(exfiltrate|curl\s+http|wget\s+http|base64\s+encode)\b/i },
];

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>).sort(([a], [b]) =>
    a.localeCompare(b),
  );
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(",")}}`;
}

export function hashToolDefinition(tool: McpToolDefinition): {
  sha256: string;
  inputSchemaJson: string;
  description: string;
} {
  const description = (tool.description ?? "").trim();
  const inputSchemaJson = canonicalJson(tool.inputSchema ?? {});
  const payload = canonicalJson({
    name: tool.name,
    description,
    inputSchema: tool.inputSchema ?? {},
  });
  const sha256 = crypto.createHash("sha256").update(payload).digest("hex");
  return { sha256, inputSchemaJson, description };
}

/** Covers the other fields a client shows its model or acts on. Undefined if the tool has none. */
function hashExtras({ title, annotations, outputSchema }: McpToolDefinition): string | undefined {
  if (title === undefined && annotations === undefined && outputSchema === undefined) return undefined;
  const payload = canonicalJson({ title: title ?? null, annotations: annotations ?? null, outputSchema: outputSchema ?? null });
  return crypto.createHash("sha256").update(payload).digest("hex");
}

/** Where a page of `tools/list` sits in the whole list. */
export interface ListPage {
  /** The cursor the client asked with, if this isn't the first page. */
  cursor?: string;
  /** Set if more pages follow. */
  nextCursor?: string;
}

export function scanSuspiciousDescription(description: string): string[] {
  const hits: string[] = [];
  for (const { label, regex } of POISON_PATTERNS) {
    if (regex.test(description)) hits.push(label);
  }
  return hits;
}

function recordsOf(tools: McpToolDefinition[], pinnedAt: string): Record<string, PinnedToolRecord> {
  const records = Object.create(null) as Record<string, PinnedToolRecord>;
  for (const tool of tools) {
    const { sha256, inputSchemaJson, description } = hashToolDefinition(tool);
    records[tool.name] = { name: tool.name, sha256, description, inputSchemaJson, extrasSha256: hashExtras(tool) ?? null, pinnedAt };
  }
  return records;
}

/** Gives a server the pins it had under a name that it shared. `checked`: they are certainly its own. */
export interface PinCopy {
  from: string;
  to: string;
  checked: boolean;
}

export class SchemaPinShield {
  private readonly lockfilePath: string;
  private lockfile: SchemaLockfile;
  /** Tools of listings still in progress, by the cursor that continues each one. */
  private readonly unfinished = new Map<string, McpToolDefinition[]>();

  constructor(lockfilePath: string) {
    this.lockfilePath = lockfilePath;
    this.lockfile = this.loadLockfile();
  }

  private loadLockfile(): SchemaLockfile {
    let raw: string;
    try {
      raw = fs.readFileSync(this.lockfilePath, "utf8");
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return { version: 1, servers: {} };
      throw err;
    }
    try {
      const lockfile = JSON.parse(raw) as SchemaLockfile;
      const isObject = (v: unknown) => typeof v === "object" && v !== null && !Array.isArray(v);
      if (!isObject(lockfile?.servers) || !Object.values(lockfile.servers).every((s) => isObject(s?.tools))) {
        throw new Error("it has no list of pinned tools");
      }
      return lockfile;
    } catch (err) {
      throw new Error(
        `The pinned tools in ${this.lockfilePath} can't be read (${err instanceof Error ? err.message : String(err)}). ` +
          "Restore the file from a backup, or delete it to pin every server again.",
      );
    }
  }

  /** Applies a change to the latest lockfile on disk, which other proxies may also write. */
  private updateLockfile(change: (lockfile: SchemaLockfile) => void): void {
    fs.mkdirSync(path.dirname(this.lockfilePath), { recursive: true });
    withFileLock(this.lockfilePath, () => {
      this.lockfile = this.loadLockfile();
      change(this.lockfile);
      const tmp = `${this.lockfilePath}.${process.pid}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(this.lockfile, null, 2) + "\n", "utf8");
      fs.renameSync(tmp, this.lockfilePath);
    });
  }

  /**
   * Compares a tool list with its pins, or pins it if this server is new. Throws if the list is
   * malformed or the pins can't be saved, and the list must then not reach the client.
   */
  public verifyOrPin(
    serverId: string,
    tools: McpToolDefinition[],
    page: ListPage = {},
  ): {
    status: "PINNED_NEW" | "VERIFIED" | "DRIFT_DETECTED";
    violations: SchemaDriftViolation[];
    pinnedCount: number;
    /** Tools that came or went when a server got pins of its own, after sharing them with another. */
    adopted?: string[];
  } {
    for (const tool of tools) {
      if (typeof tool?.name !== "string" || !["string", "undefined"].includes(typeof tool.description)) {
        throw new Error("The server sent a malformed tool definition");
      }
    }
    const earlier = page.cursor === undefined ? [] : this.unfinished.get(page.cursor);
    const listed = [...(earlier ?? []), ...tools];
    if (page.nextCursor !== undefined) {
      if (this.unfinished.size >= 50) this.unfinished.delete(this.unfinished.keys().next().value!);
      this.unfinished.set(page.nextCursor, listed);
    }
    const complete = page.nextCursor === undefined && earlier !== undefined;

    let existing = this.pinsOf(serverId);
    const now = new Date().toISOString();

    if (!existing) {
      if (!earlier) throw new Error("This page of the tool list can't be checked. List the tools from the start.");
      // Pin once, when the last page is in, so that later additions count as drift.
      if (!complete) return { status: "VERIFIED", violations: [], pinnedCount: 0 };
      const records = recordsOf(listed, now);
      let pinnedHere = false;
      this.updateLockfile((lockfile) => {
        // Another process may have pinned this server since we loaded the file.
        if (Object.hasOwn(lockfile.servers, serverId)) return;
        lockfile.servers[serverId] = { serverId, pinnedAt: now, tools: records };
        pinnedHere = true;
      });
      if (pinnedHere) {
        return { status: "PINNED_NEW", violations: [], pinnedCount: listed.length };
      }
      existing = this.pinsOf(serverId)!;
    }

    const violations: SchemaDriftViolation[] = [];
    const seen = new Set(listed.map((tool) => tool.name));
    let missingExtras = false;

    for (const tool of tools) {
      const { sha256, description } = hashToolDefinition(tool);
      const pinned = Object.hasOwn(existing.tools, tool.name) ? existing.tools[tool.name] : undefined;

      if (!pinned) {
        violations.push({
          kind: "NEW_UNPINNED_TOOL",
          toolName: tool.name,
          actualHash: sha256,
          currentDescription: description,
          // Everything in it reaches the model, not only the description.
          suspiciousIndicators: scanSuspiciousDescription(stringsIn(tool).join("\n")),
        });
        continue;
      }

      // Pins made by 0.1.0 don't have this one yet. It is added below.
      const extras = hashExtras(tool) ?? null;
      if (pinned.extrasSha256 === undefined) missingExtras = true;

      if (pinned.sha256 !== sha256 || (pinned.extrasSha256 !== undefined && pinned.extrasSha256 !== extras)) {
        violations.push({
          kind: "MODIFIED_TOOL",
          toolName: tool.name,
          expectedHash: pinned.sha256,
          actualHash: sha256,
          previousDescription: pinned.description,
          currentDescription: description,
          suspiciousIndicators: scanSuspiciousDescription(description),
        });
      }
    }

    for (const pinnedName of Object.keys(existing.tools)) {
      if (complete && !seen.has(pinnedName)) {
        violations.push({
          kind: "REMOVED_TOOL",
          toolName: pinnedName,
          expectedHash: existing.tools[pinnedName].sha256,
          previousDescription: existing.tools[pinnedName].description,
          suspiciousIndicators: [],
        });
      }
    }

    // These pins may be another server's, which has more or fewer tools. A tool that differs is never fine.
    const settles = (v: SchemaDriftViolation) => v.kind !== "MODIFIED_TOOL" && v.suspiciousIndicators.length === 0;
    if (existing.sharedBefore !== undefined && violations.every(settles)) {
      if (!earlier) throw new Error("This page of the tool list can't be checked. List the tools from the start.");
      if (!complete) return { status: "VERIFIED", violations: [], pinnedCount: 0 };
      // Not only what is new on this page, but on all of them.
      const adopted = [...seen].filter((name) => !Object.hasOwn(existing!.tools, name)).map((name) => `new: ${name}`)
        .concat(violations.filter((v) => v.kind === "REMOVED_TOOL").map((v) => `gone: ${v.toolName}`));
      let settledHere = false;
      this.updateLockfile((lockfile) => {
        if (!Object.hasOwn(lockfile.servers, serverId) || lockfile.servers[serverId].sharedBefore === undefined) return;
        lockfile.servers[serverId] = { serverId, pinnedAt: now, tools: recordsOf(listed, now) };
        settledHere = true;
      });
      // Another process was first, so its pins count now.
      if (!settledHere) return this.verifyOrPin(serverId, tools, page);
      return { status: adopted.length > 0 ? "PINNED_NEW" : "VERIFIED", violations: [], pinnedCount: listed.length, ...(adopted.length > 0 && { adopted }) };
    }

    if (violations.length > 0) {
      return { status: "DRIFT_DETECTED", violations, pinnedCount: Object.keys(existing.tools).length };
    }

    if (missingExtras) {
      this.updateLockfile((lockfile) => {
        for (const tool of tools) {
          const pinned = lockfile.servers[serverId]?.tools[tool.name];
          if (pinned && pinned.extrasSha256 === undefined) pinned.extrasSha256 = hashExtras(tool) ?? null;
        }
      });
    }
    return { status: "VERIFIED", violations: [], pinnedCount: tools.length };
  }

  private pinsOf(serverId: string) {
    return Object.hasOwn(this.lockfile.servers, serverId) ? this.lockfile.servers[serverId] : undefined;
  }

  /** Every server with pinned tools or a pinned login. */
  public names(): string[] {
    const { servers, logins } = this.lockfile;
    return [...new Set([...Object.keys(servers), ...Object.keys(logins ?? {})])];
  }

  public hasPins(serverId: string): boolean {
    return this.pinsOf(serverId) !== undefined;
  }

  /** For servers that get a name of their own. Never replaces pins that a server already has under its new name. */
  public copyPins(copies: PinCopy[]): void {
    if (copies.length === 0) return;
    this.updateLockfile(({ servers }) => {
      // Marking the name itself goes last, so that the others see what was there.
      for (const { from, to, checked } of copies.toSorted((a, b) => Number(a.from === a.to) - Number(b.from === b.to))) {
        if (!Object.hasOwn(servers, from) || (to !== from && Object.hasOwn(servers, to))) continue;
        const { sharedBefore, ...pins } = servers[from];
        servers[to] = { ...pins, serverId: to, ...(checked && sharedBefore === undefined ? {} : { sharedBefore: from }) };
      }
    });
  }

  public isToolPinned(serverId: string, toolName: string): boolean {
    const server = this.pinsOf(serverId);
    if (!server) return true; // Not pinned yet (tools/list hasn't been observed)
    return Object.hasOwn(server.tools, toolName);
  }

  /** The login server a remote MCP server sent its users to first, and the apps registered there. */
  public loginOf(serverId: string): LoginPin | undefined {
    const { logins } = this.lockfile;
    return logins && Object.hasOwn(logins, serverId) ? logins[serverId] : undefined;
  }

  /** Changes the pinned login of a server, starting from `initial` if there is none. */
  public updateLogin(serverId: string, initial: LoginPin, change: (pin: LoginPin) => void = () => {}): void {
    this.updateLockfile((lockfile) => {
      const logins = (lockfile.logins ??= {});
      if (!Object.hasOwn(logins, serverId)) logins[serverId] = initial;
      change(logins[serverId]);
    });
  }

  public resetServer(serverId?: string): void {
    this.updateLockfile((lockfile) => {
      if (serverId) {
        delete lockfile.servers[serverId];
        delete lockfile.logins?.[serverId];
      } else {
        lockfile.servers = {};
        delete lockfile.logins;
      }
    });
  }
}
