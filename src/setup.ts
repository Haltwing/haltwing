import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { haltwingHome } from "./shields/operator.js";
import { splitWrapped, type McpServerEntry } from "./shields/scanner.js";

type Json = Record<string, unknown>;

export interface SetupTarget {
  client: string;
  /** Shown as the agent's name in the console. */
  agentId: string;
  file: string;
}

export interface PlannedServer {
  name: string;
  /** Set for servers that Claude Code keeps per project. */
  project?: string;
  /** `update`: runs an older copy that an earlier `setup` made. */
  state: "protect" | "update" | "already" | "remote" | "unprotect";
}

export interface FilePlan {
  target: SetupTarget;
  servers: PlannedServer[];
  /** What the file held when it was read, and what it will hold. Equal if there is nothing to do. */
  before: string;
  after: string;
  error?: string;
}

export interface Installed {
  node: string;
  cli: string;
  config: string;
}

export function setupTargets(home = os.homedir()): SetupTarget[] {
  const desktop =
    process.platform === "darwin"
      ? path.join(home, "Library", "Application Support", "Claude")
      : path.join(home, ".config", "Claude");
  return [
    { client: "Claude Desktop", agentId: "claude-desktop", file: path.join(desktop, "claude_desktop_config.json") },
    { client: "Claude Code", agentId: "claude-code", file: path.join(home, ".claude.json") },
    { client: "Cursor", agentId: "cursor", file: path.join(home, ".cursor", "mcp.json") },
  ].filter((t) => fs.existsSync(t.file));
}

export function installedAt(home = haltwingHome()): Installed {
  const { version } = JSON.parse(fs.readFileSync(packageFile(), "utf8")) as { version: string };
  return {
    node: process.execPath,
    cli: path.join(home, "runtime", version, "dist", "src", "cli.js"),
    config: path.join(home, "haltwing.config.json"),
  };
}

const sourceDir = () => path.dirname(fileURLToPath(import.meta.url));
const packageFile = () => path.resolve(sourceDir(), "..", "..", "package.json");

/**
 * Copies this version next to its config. AI apps start servers from their own folder with their
 * own PATH, so the entries can't rely on npx, on the current directory, or on a network fetch.
 */
export function install(home = haltwingHome()): Installed {
  const installed = installedAt(home);
  fs.mkdirSync(home, { recursive: true, mode: 0o700 });
  const dest = path.dirname(installed.cli);
  if (path.resolve(dest) !== sourceDir()) {
    fs.cpSync(sourceDir(), dest, {
      recursive: true,
      filter: (src) => fs.statSync(src).isDirectory() || src.endsWith(".js"),
    });
    fs.copyFileSync(packageFile(), path.resolve(dest, "..", "..", "package.json"));
  }
  if (!fs.existsSync(installed.config)) {
    const at = (name: string) => path.join(home, name);
    const config = {
      lockfilePath: at("haltwing.lock.json"),
      auditLogPath: at("haltwing.audit.jsonl"),
      killSwitchFile: at("HALTWING_KILLSWITCH"),
      operatorFile: at("operator.json"),
    };
    fs.writeFileSync(installed.config, JSON.stringify(config, null, 2) + "\n", { mode: 0o600 });
  }
  return installed;
}

/** Works out the edits without making any. `undo` takes Haltwing back out of entries that setup changed. */
export function planSetup(targets: SetupTarget[], installed: Installed, undo = false, home = haltwingHome()): FilePlan[] {
  const names = new Map<string, string>();
  const parsed = targets.map((target) => {
    const before = fs.readFileSync(target.file, "utf8");
    let root: Json | undefined;
    let error: string | undefined;
    try {
      const value = JSON.parse(before || "{}") as unknown;
      if (isObject(value)) root = value;
      else error = "it isn't a JSON object";
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
    return { target, before, root, error, groups: root ? serverGroups(root) : [] };
  });

  // Names already in use first, so a new server never takes over another one's pinned tools.
  for (const { servers } of parsed.flatMap((p) => p.groups)) {
    for (const entry of Object.values(servers)) {
      const split = isObject(entry) ? splitEntry(entry) : null;
      const id = split && flagOf(entry as McpServerEntry, "--name");
      if (split && id) names.set(id, JSON.stringify(split.inner));
    }
  }

  return parsed.map(({ target, before, root, error, groups }) => {
    if (!root) return { target, servers: [], before, after: before, error };
    const planned: PlannedServer[] = [];
    let changed = false;
    for (const { project, servers } of groups) {
      for (const [name, value] of Object.entries(servers)) {
        if (!isObject(value)) continue;
        const entry = value as McpServerEntry;
        const split = splitEntry(entry);
        const say = (state: PlannedServer["state"]) => planned.push({ name, state, ...(project ? { project } : {}) });
        if (undo) {
          if (!split?.launcher.some((w) => w.startsWith(path.join(home, "runtime")))) continue;
          entry.command = split.inner[0];
          entry.args = split.inner.slice(1);
          changed = true;
          say("unprotect");
        } else if (split) {
          const old = split.launcher.find((w) => isOlderCopy(w, installed, home));
          if (old) {
            if (entry.command === old) entry.command = installed.cli;
            else entry.args = entry.args!.with(entry.args!.indexOf(old), installed.cli);
            changed = true;
          }
          say(old ? "update" : "already");
        } else if (!entry.command) {
          say("remote");
        } else {
          const inner = [entry.command, ...(entry.args ?? []).map(String)];
          const id = uniqueName(names, name, target.agentId, JSON.stringify(inner));
          entry.command = installed.node;
          entry.args = [installed.cli, "wrap", "--name", id, "--agent", target.agentId, "--config", installed.config, "--", ...inner];
          changed = true;
          say("protect");
        }
      }
    }
    return { target, servers: planned, before, after: changed ? stringifyLike(before, root) : before };
  });
}

/** Each version has its own folder, so after an upgrade the apps would go on starting the old one. */
function isOlderCopy(word: string, installed: Installed, home: string): boolean {
  const runtime = path.join(home, "runtime");
  const versionOf = (file: string) => path.relative(runtime, file).split(path.sep)[0];
  return word.startsWith(runtime + path.sep) && versionOf(word).localeCompare(versionOf(installed.cli), "en", { numeric: true }) < 0;
}

/** Saves a copy of the file, then swaps in the new version. Returns where the copy is. */
export function applyPlan(plan: FilePlan, home = haltwingHome(), now = new Date()): string {
  // Dotfile managers link these files to elsewhere, and the link has to survive.
  const file = fs.realpathSync(plan.target.file);
  if (fs.readFileSync(file, "utf8") !== plan.before) {
    throw new Error(`${plan.target.file} changed while setup was running. Nothing was written to it. Run setup again.`);
  }
  const { mode } = fs.statSync(file);
  const dir = path.join(home, "backups", now.toISOString().replace(/[:.]/g, "-"));
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const backup = path.join(dir, `${plan.target.agentId}.json`);
  fs.writeFileSync(backup, plan.before, { mode: 0o600 });
  const tmp = `${file}.haltwing-${process.pid}`;
  try {
    fs.writeFileSync(tmp, plan.after, { mode: mode & 0o777 });
    fs.renameSync(tmp, file);
  } catch (err) {
    fs.rmSync(tmp, { force: true });
    throw err;
  }
  return backup;
}

const isObject = (v: unknown): v is Json => typeof v === "object" && v !== null && !Array.isArray(v);

const splitEntry = (entry: McpServerEntry) =>
  entry.command ? splitWrapped(String(entry.command), (entry.args ?? []).map(String)) : null;

function flagOf(entry: McpServerEntry, flag: string): string | undefined {
  const args = entry.args ?? [];
  const at = args.indexOf(flag);
  return at === -1 || at > args.indexOf("--") ? undefined : args[at + 1];
}

/** Every `mcpServers` map in the file. Claude Code keeps one per project as well. */
function serverGroups(root: Json): Array<{ project?: string; servers: Json }> {
  const groups: Array<{ project?: string; servers: Json }> = [];
  if (isObject(root.mcpServers)) groups.push({ servers: root.mcpServers });
  if (isObject(root.projects)) {
    for (const [project, value] of Object.entries(root.projects)) {
      if (isObject(value) && isObject(value.mcpServers)) groups.push({ project, servers: value.mcpServers });
    }
  }
  return groups;
}

/** Tool hashes are pinned by name, so two different servers must not share one. */
function uniqueName(names: Map<string, string>, name: string, agentId: string, command: string): string {
  for (let i = 0; ; i++) {
    const id = i === 0 ? name : `${name}@${agentId}${i > 1 ? `-${i}` : ""}`;
    const owner = names.get(id);
    if (owner === undefined || owner === command) {
      names.set(id, command);
      return id;
    }
  }
}

function stringifyLike(original: string, value: Json): string {
  const indent = /^[ \t]+(?=")/m.exec(original)?.[0] ?? (original.includes("\n") ? "  " : 2);
  return JSON.stringify(value, null, indent) + (original.endsWith("\n") ? "\n" : "");
}
