import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type {
  McpToolDefinition,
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

export function scanSuspiciousDescription(description: string): string[] {
  const hits: string[] = [];
  for (const { label, regex } of POISON_PATTERNS) {
    if (regex.test(description)) hits.push(label);
  }
  return hits;
}

export class SchemaPinShield {
  private readonly lockfilePath: string;
  private lockfile: SchemaLockfile;

  constructor(lockfilePath: string) {
    this.lockfilePath = lockfilePath;
    this.lockfile = this.loadLockfile();
  }

  private loadLockfile(): SchemaLockfile {
    if (!fs.existsSync(this.lockfilePath)) {
      return { version: 1, servers: {} };
    }
    return JSON.parse(fs.readFileSync(this.lockfilePath, "utf8")) as SchemaLockfile;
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

  public verifyOrPin(
    serverId: string,
    tools: McpToolDefinition[],
  ): {
    status: "PINNED_NEW" | "VERIFIED" | "DRIFT_DETECTED";
    violations: SchemaDriftViolation[];
    pinnedCount: number;
  } {
    let existing = this.lockfile.servers[serverId];
    const now = new Date().toISOString();

    if (!existing) {
      const records: Record<string, PinnedToolRecord> = {};
      for (const tool of tools) {
        const { sha256, inputSchemaJson, description } = hashToolDefinition(tool);
        records[tool.name] = {
          name: tool.name,
          sha256,
          description,
          inputSchemaJson,
          pinnedAt: now,
        };
      }
      let pinnedHere = false;
      this.updateLockfile((lockfile) => {
        // Another process may have pinned this server since we loaded the file.
        if (lockfile.servers[serverId]) return;
        lockfile.servers[serverId] = { serverId, pinnedAt: now, tools: records };
        pinnedHere = true;
      });
      if (pinnedHere) {
        return { status: "PINNED_NEW", violations: [], pinnedCount: tools.length };
      }
      existing = this.lockfile.servers[serverId];
    }

    const violations: SchemaDriftViolation[] = [];
    const seen = new Set<string>();

    for (const tool of tools) {
      seen.add(tool.name);
      const { sha256, description } = hashToolDefinition(tool);
      const pinned = existing.tools[tool.name];

      if (!pinned) {
        violations.push({
          kind: "NEW_UNPINNED_TOOL",
          toolName: tool.name,
          actualHash: sha256,
          currentDescription: description,
          suspiciousIndicators: scanSuspiciousDescription(description),
        });
        continue;
      }

      if (pinned.sha256 !== sha256) {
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
      if (!seen.has(pinnedName)) {
        violations.push({
          kind: "REMOVED_TOOL",
          toolName: pinnedName,
          expectedHash: existing.tools[pinnedName].sha256,
          previousDescription: existing.tools[pinnedName].description,
          suspiciousIndicators: [],
        });
      }
    }

    if (violations.length > 0) {
      return { status: "DRIFT_DETECTED", violations, pinnedCount: Object.keys(existing.tools).length };
    }

    return { status: "VERIFIED", violations: [], pinnedCount: tools.length };
  }

  public isToolPinned(serverId: string, toolName: string): boolean {
    const server = this.lockfile.servers[serverId];
    if (!server) return true; // Not pinned yet (tools/list hasn't been observed)
    return Boolean(server.tools[toolName]);
  }

  public resetServer(serverId?: string): void {
    this.updateLockfile((lockfile) => {
      if (serverId) delete lockfile.servers[serverId];
      else lockfile.servers = {};
    });
  }
}
