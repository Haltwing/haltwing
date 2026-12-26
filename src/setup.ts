import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { haltwingHome } from "./shields/operator.js";
import { splitWrapped, type McpServerEntry } from "./shields/scanner.js";
import { SchemaPinShield, type PinCopy } from "./shields/schema-pin.js";
import { readLines } from "./audit/logger.js";
import { loadConfig } from "./config.js";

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
  /** What it is pinned under, if that isn't its name. `haltwing unpin` needs it. */
  id?: string;
  /** Set if it gets a new name, because it shared the old one, and so its pinned tools, with another server. */
  renamed?: { from: string; to: string };
}

export interface FilePlan {
  target: SetupTarget;
  servers: PlannedServer[];
  /** What the file held when it was read, and what it will hold. Equal if there is nothing to do. */
  before: string;
  after: string;
  error?: string;
  /** Pins to copy before the file is changed. */
  pins: PinCopy[];
}

/** What is known about the pinned tools so far, to tell whose they are. */
export interface PinHistory {
  has(serverId: string): boolean;
  /** The app whose server was pinned under this name. */
  pinnedBy(serverId: string): string | undefined;
  /** Whether a call from this app went through since then, which needs a tool list that matched. */
  workedFor(serverId: string, agentId: string): boolean;
}

const NO_HISTORY: PinHistory = { has: () => false, pinnedBy: () => undefined, workedFor: () => false };

export function readPinHistory(configFile: string): PinHistory {
  // Without a config, `setup` is about to write one that names these.
  const beside = (name: string) => path.join(path.dirname(configFile), name);
  const { lockfilePath, auditLogPath } = fs.existsSync(configFile)
    ? loadConfig(configFile, { validate: false })
    : { lockfilePath: beside("haltwing.lock.json"), auditLogPath: beside("haltwing.audit.jsonl") };
  const pins = new SchemaPinShield(lockfilePath);
  const pinnedBy = new Map<string, string>();
  const worked = new Set<string>();
  const key = (serverId: string, agentId: string) => JSON.stringify([serverId, agentId]);
  if (fs.existsSync(auditLogPath)) {
    readLines(auditLogPath, 0, (line) => {
      if (!/"(SCHEMA_PINNED|TOOL_ALLOWED)"/.test(line)) return;
      try {
        const { event, agentId, details } = JSON.parse(line) as { event: string; agentId: string; details: { serverId?: string } };
        const { serverId } = details;
        if (serverId === undefined) return;
        if (event === "TOOL_ALLOWED") worked.add(key(serverId, agentId));
        if (event !== "SCHEMA_PINNED") return;
        pinnedBy.set(serverId, agentId);
        for (const k of worked) if ((JSON.parse(k) as string[])[0] === serverId) worked.delete(k);
      } catch {
        // `haltwing verify-audit` reports broken lines.
      }
    });
  }
  return { has: (id) => pins.hasPins(id), pinnedBy: (id) => pinnedBy.get(id), workedFor: (id, agent) => worked.has(key(id, agent)) };
}

export interface Installed {
  /** Finds a Node to run with, and is what the entries start. */
  launcher: string;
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

export const packageVersion = () => (JSON.parse(fs.readFileSync(packageFile(), "utf8")) as { version: string }).version;

export function installedAt(home = haltwingHome()): Installed {
  const version = packageVersion();
  return {
    launcher: path.join(home, "bin", "haltwing-node"),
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
  fs.mkdirSync(path.dirname(installed.launcher), { recursive: true });
  const tmp = `${installed.launcher}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, launcherScript(), { mode: 0o755 });
  fs.renameSync(tmp, installed.launcher);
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

const VERSION_FOLDER = /^(v?\d+\.\d+\.\d+[\w.-]*)$/;

/** Starts the copy the way an app will, from another folder and without the PATH of a terminal. Returns what went wrong, or null. */
export function startProblem({ launcher, cli }: Installed): string | null {
  const res = spawnSync(launcher, [cli, "--version"], {
    encoding: "utf8", timeout: 30_000, cwd: "/", env: { HOME: os.homedir(), PATH: "/usr/bin:/bin:/usr/sbin:/sbin" },
  });
  if (res.status === 0 && res.stdout.trim() === packageVersion()) return null;
  return (res.error?.message ?? res.stderr.trim()) || `it ended with exit code ${res.status}`;
}

/** Links to this very Node that stay the same when it is updated, such as /opt/homebrew/bin/node. */
function lastingLinks(node: string): string[] {
  const real = fs.realpathSync(node);
  const folders = [...(process.env.PATH ?? "").split(path.delimiter), "/opt/homebrew/bin", "/usr/local/bin"];
  return folders.filter(path.isAbsolute).map((dir) => path.join(dir, "node")).filter((file) => {
    // fnm makes a folder per terminal window, and npx one per run.
    if (/fnm_multishells|node_modules|^\/(private\/)?(tmp|var\/folders|run)\//.test(file)) return false;
    if (file.split(path.sep).some((part) => VERSION_FOLDER.test(part))) return false;
    try {
      return fs.realpathSync(file) === real;
    } catch {
      return false;
    }
  });
}

/**
 * Updating Node usually removes the folder of the old version. An entry that names that folder
 * would stop working, so the entries start this script, which looks for a Node that is there.
 */
export function launcherScript(node = process.execPath): string {
  const quote = (text: string) => `'${text.replace(/'/g, "'\\''")}'`;
  const parts = node.split(path.sep);
  const at = parts.findIndex((part) => VERSION_FOLDER.test(part));
  const otherVersions = at === -1 ? [] : [`${quote(parts.slice(0, at).join("/") + "/")}*${quote("/" + parts.slice(at + 1).join("/"))}`];
  const candidates = [
    ...new Set([...lastingLinks(node), node].map(quote)), ...otherVersions,
    '"$(command -v node)"', "/opt/homebrew/bin/node", "/usr/local/bin/node", "/usr/bin/node", '"$HOME/.volta/bin/node"',
  ];
  return `#!/bin/sh
# Written by \`haltwing setup\`. Starts Haltwing with a Node that is still there after an update.
for node in ${candidates.join(" \\\n  ")}
do
  [ -x "$node" ] || continue
  "$node" -e 'process.exit(parseInt(process.versions.node) >= 20 ? 0 : 1)' </dev/null >/dev/null 2>&1 || continue
  exec "$node" "$@"
done
echo "[haltwing] Found no Node 20 or newer, so this server was not started. Install Node, then run: npx haltwing@latest setup" >&2
exit 127
`;
}

/** One server entry that runs a command. */
interface Local {
  name: string;
  agentId: string;
  project?: string;
  entry: McpServerEntry;
  split: ReturnType<typeof splitWrapped>;
  /** Whether an earlier `setup` wrote it, and so may change it. */
  ours: boolean;
  /** The name it runs under so far, if it is wrapped. */
  id?: string;
  server: string;
}

/**
 * Gives every server a name of its own, because tools are pinned by name. Up to 0.2.0, servers with the
 * same name in two apps or projects shared one, and the second one was frozen for not being the first.
 */
function assignNames(locals: Local[], history: PinHistory): { names: Map<Local, string>; pins: PinCopy[] } {
  const taken = new Map<string, string>();
  const names = new Map<Local, string>();
  const give = (local: Local, id: string) => {
    names.set(local, id);
    taken.set(id, local.server);
  };
  // What someone wrapped by hand stays as it is.
  for (const local of locals) if (!local.ours && local.id !== undefined) give(local, local.id);
  // Whoever the pins were made for keeps the name.
  const ours = locals.filter((l) => l.ours && l.id !== undefined);
  const madeFor = (l: Local) => Number(history.pinnedBy(l.id!) === l.agentId);
  for (const local of ours.toSorted((a, b) => madeFor(b) - madeFor(a))) {
    const owner = taken.get(local.id!);
    if (owner === undefined || owner === local.server) give(local, local.id!);
  }
  for (const local of locals.filter((l) => !names.has(l))) {
    const { name, agentId, server } = local;
    for (let i = 0; ; i++) {
      const id = i === 0 ? name : `${name}@${agentId}${i > 1 ? `-${i}` : ""}`;
      const owner = taken.get(id);
      if (owner !== undefined ? owner !== server : history.has(id) && ![undefined, agentId].includes(history.pinnedBy(id))) continue;
      give(local, id);
      break;
    }
  }

  const pins = new Map<string, PinCopy>();
  const before = (l: Local) => l.id ?? l.name;
  // A server that isn't wrapped yet may have been before `setup --undo`. One that joins others that are, is new.
  const sharedWith = (local: Local) => locals.filter((l) => l !== local && before(l) === before(local) && (l.id === undefined) === (local.id === undefined));
  const ownerIsHere = (id: string) => locals.some((l) => before(l) === id && l.agentId === history.pinnedBy(id));
  for (const local of locals) {
    const [from, to] = [before(local), names.get(local)!];
    if (!history.has(from)) continue;
    if (to !== from) {
      // All projects are one app in the log, so what worked there was the one that runs under this name already.
      const worked = history.workedFor(from, local.agentId) && !locals.some((l) => l !== local && l.id === from && l.agentId === local.agentId);
      // A server that never had these pins, and whose name belongs to one that is still there, is new.
      const isNew = local.id === undefined && !sharedWith(local).some((l) => names.get(l) === from) && !worked && ownerIsHere(from);
      if (history.has(to) || isNew) continue;
      // Pins are certainly its own if it is the only one of its app that had the name, and it worked with them.
      const alone = !sharedWith(local).some((l) => l.agentId === local.agentId);
      pins.set(to, { from, to, checked: alone && history.workedFor(from, local.agentId) });
    } else if (local.ours || local.id === undefined) {
      // It keeps the name, but the pins may have been made for one that has to leave.
      const owner = history.pinnedBy(from);
      const moved = sharedWith(local).filter((l) => names.get(l) !== from && !history.has(names.get(l)!));
      const inherited = moved.length > 0 && !ownerIsHere(from) && !history.workedFor(from, local.agentId);
      if (inherited || moved.some((l) => owner === undefined || owner === l.agentId)) pins.set(to, { from, to, checked: false });
    }
  }
  return { names, pins: [...pins.values()] };
}

/** Works out the edits without making any. `undo` takes Haltwing back out of entries that setup changed. */
export function planSetup(targets: SetupTarget[], installed: Installed, undo = false, home = haltwingHome(), history = NO_HISTORY): FilePlan[] {
  const runtime = path.join(home, "runtime") + path.sep;
  const parsed = targets.map((target) => {
    let before = "";
    let root: Json | undefined;
    let error: string | undefined;
    try {
      before = fs.readFileSync(target.file, "utf8");
      const value = JSON.parse(before || "{}") as unknown;
      if (isObject(value)) root = value;
      else error = "it isn't a JSON object";
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
    const locals = new Map<McpServerEntry, Local>();
    for (const { project, servers } of root ? serverGroups(root) : []) {
      for (const [name, value] of Object.entries(servers)) {
        const entry = value as McpServerEntry;
        if (!isObject(value) || !entry.command) continue;
        const split = splitEntry(entry);
        const id = split ? flagOf(entry, "--name") : undefined;
        const agentId = (split && flagOf(entry, "--agent")) || target.agentId;
        const inner = split?.inner ?? [entry.command, ...(entry.args ?? []).map(String)];
        const ours = Boolean(split?.launcher.some((w) => w.startsWith(runtime)));
        locals.set(entry, { name, agentId, project, entry, split, ours, id, server: identity(agentId, inner, entry, project) });
      }
    }
    return { target, before, root, error, groups: root ? serverGroups(root) : [], locals };
  });

  // Wrapped by hand and without a name: it runs under the name of its command, which isn't ours to manage.
  const managed = parsed.flatMap((p) => [...p.locals.values()]).filter((l) => l.split === null || l.id !== undefined);
  const { names, pins } = undo ? { names: new Map<Local, string>(), pins: [] } : assignNames(managed, history);

  return parsed.map(({ target, before, root, error, groups, locals }) => {
    if (!root) return { target, servers: [], before, after: before, error, pins: [] };
    const planned: PlannedServer[] = [];
    const copies: PinCopy[] = [];
    let changed = false;
    for (const { project, servers } of groups) {
      for (const [name, value] of Object.entries(servers)) {
        if (!isObject(value)) continue;
        const entry = value as McpServerEntry;
        const local = locals.get(entry);
        const split = local?.split;
        const id = local && names.get(local);
        const say = (state: PlannedServer["state"], more: Partial<PlannedServer> = {}) =>
          planned.push({ name, state, ...(project ? { project } : {}), ...more });
        copies.push(...pins.filter((p) => p.to === id));
        if (undo) {
          if (!split || !local?.ours) continue;
          entry.command = split.inner[0];
          entry.args = split.inner.slice(1);
          changed = true;
          say("unprotect");
        } else if (split) {
          const cli = split.launcher.find((w) => w.startsWith(runtime));
          const oldCli = cli !== undefined && (isOlderCopy(cli, installed, home) || !fs.existsSync(cli));
          // Up to 0.2.0 the command was a Node of one version, which an update of Node may have removed.
          const oldNode = cli !== undefined && entry.args?.[0] === cli && entry.command !== installed.launcher;
          const renamed = local.id !== undefined && id !== undefined && local.id !== id ? { from: local.id, to: id } : undefined;
          if (oldCli) {
            if (entry.command === cli) entry.command = installed.cli;
            else entry.args = entry.args!.with(entry.args!.indexOf(cli), installed.cli);
          }
          if (oldNode) entry.command = installed.launcher;
          if (renamed) entry.args = entry.args!.with(entry.args!.indexOf("--name") + 1, renamed.to);
          const update = oldCli || oldNode || renamed !== undefined;
          changed ||= update;
          say(update ? "update" : "already", renamed && { renamed });
        } else if (!entry.command) {
          say("remote");
        } else {
          const inner = [entry.command, ...(entry.args ?? []).map(String)];
          entry.command = installed.launcher;
          entry.args = [installed.cli, "wrap", "--name", id!, "--agent", target.agentId, "--config", installed.config, "--", ...inner];
          changed = true;
          say("protect", id === name ? {} : { id });
        }
      }
    }
    return { target, servers: planned, before, after: changed ? stringifyLike(before, root) : before, pins: copies };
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

/**
 * What makes a server the same one. Two apps can start the same command and still get different
 * tools, because each has its own settings and its own moment of downloading the package. In two projects,
 * `node server.mjs` is a different file.
 */
const identity = (agentId: string, inner: string[], entry: McpServerEntry, project?: string) =>
  JSON.stringify([agentId, inner, entry.env ?? null, project ?? null]);

function stringifyLike(original: string, value: Json): string {
  const indent = /^[ \t]+(?=")/m.exec(original)?.[0] ?? (original.includes("\n") ? "  " : 2);
  return JSON.stringify(value, null, indent) + (original.endsWith("\n") ? "\n" : "");
}
