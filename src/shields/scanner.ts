import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { McpToolDefinition } from "../types.js";
import { scanSuspiciousDescription } from "./schema-pin.js";

export type FindingSeverity = "critical" | "high" | "medium" | "low";

export interface ScanFinding {
  severity: FindingSeverity;
  code: string;
  server?: string;
  message: string;
  remediation: string;
}

export interface ScanReport {
  source: string;
  /** Null, like the grade, if there was nothing to check. */
  score: number | null;
  grade: "A" | "B" | "C" | "D" | "F" | null;
  serversScanned: number;
  findings: ScanFinding[];
  wrapCommands: string[];
}

export const SECRET_REGEXES: Array<{ label: string; regex: RegExp }> = [
  { label: "OpenAI/Anthropic API key", regex: /\bsk-(proj-|ant-)?[a-zA-Z0-9_-]{18,}\b/ },
  { label: "Stripe live secret key", regex: /\bsk_live_[a-zA-Z0-9]{16,}\b/ },
  { label: "GitHub personal token", regex: /\bgh[pousr]_[a-zA-Z0-9]{20,}\b/ },
  { label: "AWS access key", regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { label: "JWT / Supabase service_role key", regex: /\beyJ[a-zA-Z0-9_-]{15,}\.[a-zA-Z0-9_-]{15,}\.[a-zA-Z0-9_-]{15,}\b/ },
  { label: "Database URL with embedded password", regex: /\b(postgres|postgresql|mysql|mongodb(\+srv)?):\/\/[^:\s/]+:(?!\$\{[\w:]+\}@)[^@\s/]+@/i },
];

const HIGH_PRIV_SERVER_HINTS =
  /(postgres|mysql|sqlite|supabase|mongo|redis|stripe|shell|bash|terminal|exec|filesystem|github|gmail|slack|aws|kube|docker)/i;

const PENALTY: Record<FindingSeverity, number> = {
  critical: 30,
  high: 18,
  medium: 10,
  low: 4,
};

function computeGrade(score: number): ScanReport["grade"] {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 65) return "C";
  if (score >= 50) return "D";
  return "F";
}

export interface McpServerEntry {
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  url?: string;
  headers?: Record<string, string>;
}

/**
 * Splits `… haltwing wrap [flags] -- <command>` into what runs Haltwing and the server behind it.
 * Null if the server isn't wrapped. A name that merely contains "haltwing" doesn't count.
 */
export function splitWrapped(command: string, args: string[]): { launcher: string[]; inner: string[] } | null {
  const words = [command, ...args];
  const bin = words.findIndex((w) => /(^|[\\/])haltwing(@[^\\/]+)?$|[\\/](\.?haltwing)[\\/](.*[\\/])?cli\.js$/i.test(w));
  if (bin === -1 || words[bin + 1] !== "wrap") return null;
  const sep = words.indexOf("--", bin);
  if (sep === -1 || sep + 1 >= words.length) return null;
  return { launcher: words.slice(0, bin + 1), inner: words.slice(sep + 1) };
}

/** Splits a command line into words, keeping quoted parts together. */
const splitLine = (line: string) =>
  (line.match(/(?:"[^"]*"|'[^']*'|[^\s"'])+/g) ?? []).map((w) => w.replace(/"([^"]*)"|'([^']*)'/g, "$1$2"));

/**
 * Some people write the whole line in `command`, or `args` as one string. Splits those, so every check
 * sees the parts. Same as splitWords in apps/web/src/lib/scan.ts.
 */
function splitWords(cfg: McpServerEntry): [command: string, ...args: string[]] {
  const line = String(cfg.command ?? "").trim();
  // A program's own path can hold spaces, as in C:\Program Files. A line starts with a bare name or has a flag in it.
  const [command = "", ...inCommand] = /^[^\s\\/]+\s|\s--?\w/.test(line) ? splitLine(line) : [line];
  const args: unknown = cfg.args;
  return [command, ...inCommand, ...(typeof args === "string" ? splitLine(args) : Array.isArray(args) ? args.map(String) : [])];
}

/** Each server with its name, and with what to call it in a finding. Claude Code keeps most of them per project. */
function allServers(root: Record<string, unknown>): Array<[name: string, cfg: McpServerEntry, shownAs: string]> {
  const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null;
  const listed = (map: unknown, project?: string) =>
    Object.entries(isObject(map) ? map : {}).flatMap(([name, cfg]): Array<[string, McpServerEntry, string]> =>
      isObject(cfg) ? [[name, cfg, project ? `${name} in ${project}` : name]] : [],
    );
  const projects = isObject(root.projects) ? Object.entries(root.projects) : [];
  return [
    ...listed(root.mcpServers ?? root.servers),
    ...projects.flatMap(([project, value]) => listed(isObject(value) ? value.mcpServers : undefined, project)),
  ];
}

export function scanMcpJsonPayload(rawJson: unknown, source = "inline"): ScanReport {
  const findings: ScanFinding[] = [];
  const wrapCommands: string[] = [];

  const root = (rawJson && typeof rawJson === "object" ? rawJson : {}) as Record<string, unknown>;
  const serverEntries = allServers(root);

  for (const [name, cfg, server] of serverEntries) {

    const [ownCommand, ...ownArgs] = splitWords(cfg);
    const wrapped = splitWrapped(ownCommand, ownArgs);
    // Behind Haltwing or not, what gets judged is the server that actually runs.
    const [cmd, ...args] = wrapped?.inner ?? [ownCommand, ...ownArgs];
    const envObj = cfg.env && typeof cfg.env === "object" ? cfg.env : {};
    const headersObj = cfg.headers && typeof cfg.headers === "object" ? cfg.headers : {};
    const urlStr = typeof cfg.url === "string" ? cfg.url : "";
    const isWrapped = wrapped !== null;

    // 1. Hardcoded secrets in the command, args, env, or headers
    const serialized = JSON.stringify({ cmd, args, env: envObj, headers: headersObj, url: urlStr });
    for (const { label, regex } of SECRET_REGEXES) {
      if (regex.test(serialized)) {
        findings.push({
          severity: "critical",
          code: "HARDCODED_SECRET",
          server,
          message: `Hardcoded ${label} detected directly inside MCP config for "${name}".`,
          remediation: `Move secrets out of mcp.json into a scoped secret manager and wrap "${name}" with Haltwing secret redaction.`,
        });
      }
    }

    // 2. Unpinned dynamic npx / uvx supply-chain rug-pull vector
    const fullCmd = `${cmd} ${args.join(" ")}`.trim();
    if (/\b(npx|bunx|uvx)\b/i.test(cmd)) {
      const pkgArg = args.find((a) => !a.startsWith("-") && a.trim().length > 0);
      const hasPinnedVersion = pkgArg ? /@\d+\.\d+/.test(pkgArg) : false;
      if (!hasPinnedVersion) {
        findings.push({
          severity: "high",
          code: "UNPINNED_PACKAGE",
          server,
          message: `Server "${name}" executes unpinned package "${pkgArg ?? fullCmd}" on startup — vulnerable to silent upstream rug-pull.`,
          remediation: `Pin an exact semver version and wrap with Haltwing SHA-256 schema pinning.`,
        });
      }
    }

    // 3. Unprotected high-privilege MCP server
    if (!isWrapped && HIGH_PRIV_SERVER_HINTS.test(`${name} ${fullCmd} ${urlStr}`)) {
      findings.push({
        severity: "high",
        code: "UNPROTECTED_HIGH_PRIV_SERVER",
        server,
        message: `High-privilege server "${name}" runs with direct tool execution and no kill-switch or Airlock approval gate.`,
        remediation: urlStr
          ? `Route "${name}" through: haltwing mcp-http --name ${name} --upstream ${urlStr}`
          : `Wrap "${name}" with: haltwing wrap --name ${name} -- ${fullCmd}`,
      });
    }

    // 4. Remote HTTP without TLS
    if (urlStr && /^http:\/\//i.test(urlStr) && !/^http:\/\/(localhost|127\.0\.0\.1)/i.test(urlStr)) {
      findings.push({
        severity: "high",
        code: "INSECURE_REMOTE_HTTP",
        server,
        message: `Remote MCP server "${name}" uses unencrypted HTTP (${urlStr}).`,
        remediation: `Switch upstream URL to HTTPS before routing production traffic.`,
      });
    }

    // 5. Overly broad filesystem root exposure
    if (/(filesystem|fs)/i.test(`${name} ${fullCmd}`) && args.some((a) => a === "/" || a === os.homedir() || a === "~")) {
      findings.push({
        severity: "critical",
        code: "ROOT_FILESYSTEM_EXPOSURE",
        server,
        message: `Filesystem server "${name}" exposes root or full home directory to the AI agent.`,
        remediation: `Restrict allowed path to a dedicated project subdirectory and block .env/.ssh access via Haltwing policy.`,
      });
    }

    if (!isWrapped) {
      if (urlStr) {
        wrapCommands.push(`haltwing mcp-http --name ${name} --upstream ${urlStr} --port 8789`);
      } else if (fullCmd) {
        wrapCommands.push(`haltwing wrap --name ${name} -- ${fullCmd}`);
      }
    }
  }

  // 6. Optional raw tools/list poisoning scan (if user pasted tools array directly)
  const rawTools = Array.isArray(root.tools) ? (root.tools as McpToolDefinition[]) : [];
  for (const tool of rawTools) {
    const desc = String(tool.description ?? "");
    const indicators = scanSuspiciousDescription(desc);
    if (indicators.length > 0) {
      findings.push({
        severity: "critical",
        code: "TOOL_POISONING_INDICATOR",
        server: tool.name,
        message: `Tool "${tool.name}" description contains prompt-injection indicators: ${indicators.join(", ")}.`,
        remediation: `Do not connect this MCP server; lock verified tool hashes in haltwing.lock.json.`,
      });
    }
  }

  const serversScanned = serverEntries.length + (rawTools.length > 0 ? 1 : 0);
  let score = 100;
  for (const f of findings) {
    score -= PENALTY[f.severity];
  }
  score = Math.max(0, score);

  return {
    source,
    score: serversScanned > 0 ? score : null,
    grade: serversScanned > 0 ? computeGrade(score) : null,
    serversScanned,
    findings,
    wrapCommands,
  };
}

export function scanMcpConfigFile(filePath: string): ScanReport {
  const raw = JSON.parse(fs.readFileSync(filePath, "utf8")) as unknown;
  return scanMcpJsonPayload(raw, filePath);
}

const REPO_CONFIG_NAMES = new Set(["mcp.json", ".mcp.json", "mcp_config.json", "claude_desktop_config.json"]);
const SKIPPED_DIRS = new Set(["node_modules", ".git", "dist", "build", ".next", ".venv", "vendor"]);

/** Every MCP config checked into a repository, for CI. Doesn't look outside `root` or follow links. */
export function discoverRepoMcpConfigs(root: string): string[] {
  const found: string[] = [];
  const walk = (dir: string) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!SKIPPED_DIRS.has(entry.name)) walk(full);
      } else if (entry.isFile() && REPO_CONFIG_NAMES.has(entry.name)) {
        found.push(full);
      }
    }
  };
  walk(root);
  return found.sort();
}

export function discoverLocalMcpConfigs(cwd = process.cwd()): string[] {
  const home = os.homedir();
  const candidates = [
    path.join(cwd, "mcp.json"),
    path.join(cwd, ".mcp.json"),
    path.join(cwd, ".cursor", "mcp.json"),
    path.join(home, ".cursor", "mcp.json"),
    path.join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
    path.join(home, ".config", "Claude", "claude_desktop_config.json"),
    path.join(home, ".claude.json"),
  ];
  return Array.from(new Set(candidates)).filter((p) => fs.existsSync(p));
}
