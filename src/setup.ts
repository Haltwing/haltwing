import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { haltwingHome } from "./shields/operator.js";
import { redactSecrets } from "./shields/scan-output.js";
import { splitWrapped, type McpServerEntry } from "./shields/scanner.js";
import { SchemaPinShield, type PinCopy } from "./shields/schema-pin.js";
import { readLines } from "./audit/logger.js";
import { loadConfig } from "./config.js";
import { parseToml, placeKey, setTomlKeys, tomlList, tomlString, type TomlEdit } from "./util/toml.js";
import type { HaltwingConfig } from "./types.js";

type Json = Record<string, unknown>;

export interface SetupTarget {
  client: string;
  /** Shown as the agent's name in the console. */
  agentId: string;
  file: string;
  /** Codex keeps its settings in TOML instead of JSON. */
  toml?: boolean;
}

export interface PlannedServer {
  name: string;
  /** Set for servers that Claude Code keeps per project. */
  project?: string;
  /** `update`: runs an older copy that an earlier `setup` made. `builtin`: the app brings it and writes its entry itself. */
  state: "protect" | "update" | "already" | "remote" | "unprotect" | "builtin";
  /** What it is pinned under, if that isn't its name. `haltwing unpin` needs it. */
  id?: string;
  /** Set if it gets a new name, because it shared the old one, and so its pinned tools, with another server. */
  renamed?: { from: string; to: string };
  /** Of a remote server. Can hold a key, so only `remoteHelp` may print it. */
  url?: string;
  /** Uses the older protocol, which `mcp-http` can't sit in front of. */
  sse?: boolean;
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
    // Its command line, its app and its extension for editors all read this one.
    { client: "Codex", agentId: "codex", file: path.join(process.env.CODEX_HOME || path.join(home, ".codex"), "config.toml"), toml: true },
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
  writeOwnConfig(home);
  return installed;
}

const ownPaths = (home: string) => {
  const at = (name: string) => path.join(home, name);
  return { lockfilePath: at("haltwing.lock.json"), auditLogPath: at("haltwing.audit.jsonl"), killSwitchFile: at("HALTWING_KILLSWITCH"), operatorFile: at("operator.json") };
};

/** The settings in a person's home folder. Never replaces them. */
export function writeOwnConfig(home = haltwingHome()): string {
  const { config } = installedAt(home);
  fs.mkdirSync(home, { recursive: true, mode: 0o700 });
  if (fs.existsSync(config)) return config;
  // Several servers can start at once, and none may read a file that is only half there.
  const tmp = `${config}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(ownPaths(home), null, 2) + "\n", { mode: 0o600 });
  try {
    fs.linkSync(tmp, config);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
  } finally {
    fs.rmSync(tmp, { force: true });
  }
  return config;
}

/**
 * A person's own settings, whichever folder this runs in. A repository can hold a haltwing.config.json, and what
 * it starts itself must not listen to that.
 */
export const loadOwnConfig = (home = haltwingHome()): HaltwingConfig => loadConfig(writeOwnConfig(home));

const VERSION_FOLDER = /^(v?\d+\.\d+\.\d+[\w.-]*)$/;

/** Starts the copy the way an app will, from another folder and without the PATH of a terminal. Returns what went wrong, or null. */
export function startProblem({ launcher, cli }: Installed, timeoutMs = 30_000): string | null {
  const res = spawnSync(launcher, [cli, "--version"], {
    encoding: "utf8", timeout: timeoutMs, cwd: "/", env: { HOME: os.homedir(), PATH: "/usr/bin:/bin:/usr/sbin:/sbin" },
  });
  if (res.status === 0 && res.stdout.trim() === packageVersion()) return null;
  if ((res.error as NodeJS.ErrnoException | undefined)?.code === "ETIMEDOUT") {
    return `It took longer than ${Math.round(timeoutMs / 1000)} seconds to start. The computer may be busy. Run setup again.`;
  }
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
      const value = target.toml ? codexServers(before) : (JSON.parse(before || "{}") as unknown);
      if (isObject(value)) root = value;
      else error = "it isn't a JSON object";
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
    const locals = new Map<McpServerEntry, Local>();
    for (const { project, servers } of root ? serverGroups(root) : []) {
      for (const [name, value] of Object.entries(servers)) {
        const entry = value as McpServerEntry;
        if (!isObject(value) || !entry.command || isBuiltin(target, entry)) continue;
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
        } else if (isBuiltin(target, entry)) {
          say("builtin");
        } else if (!entry.command) {
          const url = (entry as { url?: unknown }).url;
          const type = (entry as { type?: unknown }).type;
          if (typeof url === "string") say("remote", { url, ...((type === "sse" || /\/sse\/?([?#]|$)/.test(url)) && { sse: true }) });
          else say("remote");
        } else {
          const inner = [entry.command, ...(entry.args ?? []).map(String)];
          entry.command = installed.launcher;
          entry.args = [installed.cli, "wrap", "--name", id!, "--agent", target.agentId, "--config", installed.config, "--", ...inner];
          if (target.toml) waitForPeople(entry);
          changed = true;
          say("protect", id === name ? {} : { id });
        }
      }
    }
    try {
      const after = !changed ? before : target.toml ? withCodexServers(before, root, undo ? home : null) : ((undo && originalText(root, target, home)) || stringifyLike(before, root));
      return { target, servers: planned, before, after, pins: copies };
    } catch (err) {
      return { target, servers: [], before, after: before, error: err instanceof Error ? err.message : String(err), pins: [] };
    }
  });
}

/**
 * The text of the file from before `setup`, if undoing leads back to exactly that content. A backup keeps the layout,
 * and what the entries don't say any more, such as that there were no `args`. Null if something else changed since.
 */
export function originalText(undone: Json, { agentId }: SetupTarget, home: string): string | null {
  const contentOf = (root: Json) => {
    const copy = structuredClone(root);
    for (const { servers } of serverGroups(copy)) {
      for (const value of Object.values(servers)) {
        const entry = value as McpServerEntry;
        if (!isObject(value) || !entry.command) continue;
        // In a fixed place, because an entry that had none gets them at the end.
        const args = (entry.args ?? []).map(String);
        delete entry.args;
        entry.args = args;
      }
    }
    return JSON.stringify(copy);
  };
  const wanted = contentOf(undone);
  const backups = path.join(home, "backups");
  try {
    for (const dir of fs.readdirSync(backups).sort().reverse()) {
      const file = path.join(backups, dir, `${agentId}.json`);
      if (!fs.existsSync(file)) continue;
      const text = fs.readFileSync(file, "utf8");
      if (contentOf(JSON.parse(text || "{}") as Json) === wanted) return text;
    }
  } catch {
    // No backups, or one that can't be read. The servers are restored all the same.
  }
  return null;
}

/**
 * The ChatGPT app adds servers of its own to the Codex config, from inside itself, and writes their entries again
 * when it likes. Some also check who starts them.
 */
const isBuiltin = (target: SetupTarget, entry: McpServerEntry) => Boolean(target.toml) && /(^|\/)(ChatGPT|Codex)( [\w ]+)?\.app\//.test(String(entry.command ?? ""));

const CODEX_SERVERS = "mcp_servers";
/** Codex waits this long for a tool if nothing else is set, and a held call waits longer for a person. */
const CODEX_WAITS_SEC = 60;
const WAIT_SEC = 120;

function waitForPeople(entry: McpServerEntry): void {
  const waits = entry as { tool_timeout_sec?: unknown };
  if (Number(waits.tool_timeout_sec ?? CODEX_WAITS_SEC) < WAIT_SEC) waits.tool_timeout_sec = WAIT_SEC;
}

/** The servers in a Codex config, in the shape that the other apps use. */
function codexServers(text: string): Json {
  const servers = parseToml(text).root[CODEX_SERVERS] ?? {};
  if (!isObject(servers)) throw new Error(`${CODEX_SERVERS} isn't a table`);
  for (const [name, entry] of Object.entries(servers)) {
    if (!isObject(entry)) continue;
    const { command, args } = entry;
    const words = args === undefined || (Array.isArray(args) && args.every((a) => typeof a === "string"));
    if (command !== undefined && (typeof command !== "string" || !words)) throw new Error(`the command of ${JSON.stringify(name)} isn't a text with a list of texts`);
  }
  return { mcpServers: servers };
}

const sameCommand = (a: McpServerEntry, b: McpServerEntry) => JSON.stringify([a.command, a.args ?? []]) === JSON.stringify([b.command, b.args ?? []]);

/** Changes only what is different about the servers. To undo, `home` is where the copies from before are, for how it was written then. */
function withCodexServers(before: string, wanted: Json, home: string | null): string {
  const KEYS = ["command", "args", "tool_timeout_sec"] as const;
  const doc = parseToml(before);
  const now = doc.root[CODEX_SERVERS] as Record<string, McpServerEntry>;
  const copies = home === null ? [] : codexCopies(home);
  const edits: TomlEdit[] = [];
  for (const [name, entry] of Object.entries(wanted.mcpServers as Record<string, McpServerEntry>)) {
    if (!isObject(entry) || !entry.command || sameCommand(entry, now[name])) continue;
    const path = [CODEX_SERVERS, name];
    const old = copies.find((c) => isObject(c.servers[name]) && sameCommand(c.servers[name] as McpServerEntry, entry));
    const values = { command: tomlString(String(entry.command)), args: tomlList(((entry.args ?? []) as string[]).map(String)), tool_timeout_sec: String((entry as Json).tool_timeout_sec) };
    for (const key of KEYS) {
      if (old) {
        const place = old.doc.places.get(placeKey(...path, key));
        edits.push({ path, key, raw: place ? old.text.slice(place.start, place.end) : null });
      } else if (key !== "tool_timeout_sec" || (home === null && (entry as Json)[key] !== undefined)) edits.push({ path, key, raw: values[key] });
    }
  }
  const after = setTomlKeys(before, doc, edits, ["command", "args"]);
  // Codex wouldn't start with a broken file, so it is read once more before anything is written.
  const check = parseToml(after).root[CODEX_SERVERS] as Record<string, McpServerEntry>;
  for (const [name, entry] of Object.entries(wanted.mcpServers as Record<string, McpServerEntry>)) {
    if (isObject(entry) && entry.command && !sameCommand(check[name], entry)) throw new Error(`${JSON.stringify(name)} couldn't be changed`);
  }
  return after;
}

/** The copies of the Codex config that `setup` made, the newest first. */
function codexCopies(home: string) {
  const backups = path.join(home, "backups");
  const dirs = fs.existsSync(backups) ? fs.readdirSync(backups).sort().reverse() : [];
  return dirs.flatMap((dir) => {
    try {
      const text = fs.readFileSync(path.join(backups, dir, "codex.toml"), "utf8");
      return [{ text, doc: parseToml(text), servers: codexServers(text).mcpServers as Json }];
    } catch {
      // None in there, or one that can't be read. The servers are restored all the same.
      return [];
    }
  });
}

/** Each version has its own folder, so after an upgrade the apps would go on starting the old one. */
function isOlderCopy(word: string, installed: Installed, home: string): boolean {
  const runtime = path.join(home, "runtime");
  const versionOf = (file: string) => path.relative(runtime, file).split(path.sep)[0];
  return word.startsWith(runtime + path.sep) && versionOf(word).localeCompare(versionOf(installed.cli), "en", { numeric: true }) < 0;
}

/** The app wrote to its file after it was read. */
class FileChanged extends Error {}

/** Saves a copy of the file, then swaps in the new version. Returns where the copy is. */
export function applyPlan(plan: FilePlan, home = haltwingHome(), now = new Date()): string {
  // Dotfile managers link these files to elsewhere, and the link has to survive.
  const file = fs.realpathSync(plan.target.file);
  const checkUnchanged = () => {
    if (fs.readFileSync(file, "utf8") !== plan.before) throw new FileChanged(`${plan.target.file} changed while setup was running. Nothing was written to it.`);
  };
  checkUnchanged();
  const { mode } = fs.statSync(file);
  const dir = path.join(home, "backups", now.toISOString().replace(/[:.]/g, "-"));
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const backup = path.join(dir, `${plan.target.agentId}.${plan.target.toml ? "toml" : "json"}`);
  fs.writeFileSync(backup, plan.before, { mode: 0o600 });
  const tmp = `${file}.haltwing-${process.pid}`;
  try {
    fs.writeFileSync(tmp, plan.after, { mode: mode & 0o777 });
    // Once more, as late as possible: an open app can write at any moment, and what it wrote must stay.
    checkUnchanged();
    fs.renameSync(tmp, file);
  } catch (err) {
    fs.rmSync(tmp, { force: true });
    throw err;
  }
  return backup;
}

export const serversToChange = (plan: FilePlan) => plan.servers.filter((s) => ["protect", "update", "unprotect"].includes(s.state));

/** Whether an address is on this computer. Haltwing itself may be behind it, and that can't be told from here. */
export function isLocalAddress(url: string): boolean {
  try {
    return /^(localhost|127\.0\.0\.1|\[::1\])$/.test(new URL(url).hostname);
  } catch {
    return false;
  }
}

/** Stands in the printed command for whatever could be a key. */
const HIDDEN = "HIDDEN";

/** An address without anything that could be a key: only plain words and small numbers are shown as they are. */
function withoutKeys(raw: string): string | null {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  if (!/^https?:$/.test(url.protocol)) return null;
  const plain = (text: string) => /^([a-z]{1,12}|v?\d{1,3})([-_.]([a-z]{1,12}|v?\d{1,3})){0,2}$/.test(text);
  const host = url.host.split(".").map((part) => (redactSecrets(part) === part && !/^(?=.*\d)(?=.*[a-z]).{24,}$/.test(part) ? part : HIDDEN)).join(".");
  const parts = url.pathname.split("/").map((part) => (part === "" || plain(part) ? part : HIDDEN));
  // A name without a value can be the key itself.
  const query = [...url.searchParams].map(([name, value]) => (!plain(name) || value === "" ? HIDDEN : `${name}=${/^(true|false)$/.test(value) ? value : HIDDEN}`));
  const login = url.username || url.password ? `${HIDDEN}@` : "";
  return `${url.protocol}//${login}${host}${parts.join("/")}${query.length > 0 ? `?${query.join("&")}` : ""}`;
}

/** Says which remote servers aren't covered, and how to cover each one. Empty if there are none. */
export function remoteHelp(plans: FilePlan[], config: string): string {
  const servers = plans.flatMap((p) => p.servers.filter((s) => s.state === "remote" && s.url !== undefined && !isLocalAddress(s.url)).map((s) => ({ ...s, target: p.target })));
  if (servers.length === 0) return "";
  const quote = (text: string) => `'${text.replace(/'/g, "'\\''")}'`;
  // The same server in two apps needs only one command.
  const groups = new Map<string, typeof servers>();
  for (const s of servers) groups.set(JSON.stringify([s.name, s.url]), [...(groups.get(JSON.stringify([s.name, s.url])) ?? []), s]);
  // Tools are pinned by name, so it can't have the name of a server that runs here.
  const taken = new Set(plans.flatMap((p) => p.servers).filter((s) => s.state !== "remote").flatMap((s) => [s.name, s.id, s.renamed?.to]));
  // Out of the way of the dashboards, which take the ports from 8788 on.
  let port = 8800;
  const blocks = [...groups.values()].map((group) => {
    const { name, url, sse } = group[0];
    const word = name.replace(/[^\w.@-]+/g, "-").replace(/^-+/, "") || "remote";
    const title = `  ${word}  (${[...new Set(group.map((s) => s.target.client))].join(", ")})`;
    if (sse) return `${title}\n    It uses the older SSE protocol, which Haltwing can't cover. Ask its maker for a "Streamable HTTP" address.`;
    const shown = withoutKeys(url!);
    if (shown === null) return `${title}\n    Its address can't be read: ${group[0].target.file}`;
    let id = word;
    for (let i = 1; taken.has(id); i++) id = `${word}-remote${i > 1 ? `-${i}` : ""}`;
    taken.add(id);
    const lines = [title, `    npx haltwing mcp-http --name ${id} --port ${port} --config ${quote(config)} --upstream ${quote(shown)}`];
    if (shown.includes(HIDDEN)) lines.push(`    Replace ${HIDDEN} with what the address has there in ${group[0].target.file}. It could be a key, so it isn't shown.`);
    lines.push(`    New url in the app: http://127.0.0.1:${port++}`);
    return lines.join("\n");
  });
  const one = groups.size === 1;
  return `NOT covered: ${one ? "1 remote server" : `${groups.size} remote servers`}. ${one ? "It runs" : "They run"} somewhere else, so setup can't put Haltwing in front, and calls to ${one ? "it" : "them"} are not checked.
To cover one, run its command in a terminal and leave it running. Then change its url in the app, and leave the rest of its entry as it is.

${blocks.join("\n\n")}`;
}

/** What someone who was shown this plan said yes to. */
const agreementOn = (plan: FilePlan) =>
  JSON.stringify(serversToChange(plan).map(({ name, project, state, id, renamed }) => [name, project, state, id, renamed?.to]).sort());

const MAX_TRIES = 5;

/**
 * Changes one file. An app that is open, above all Claude Code, writes to its file all the time, so the
 * file is read and planned again right before. If the servers to change are no longer the ones that were agreed to,
 * `confirm` decides. Without a `backup` in the answer, the file wasn't changed.
 */
export async function updateFile(
  agreed: FilePlan,
  { replan, confirm, beforeWrite, home, waitMs = 200 }: {
    replan: () => FilePlan[];
    confirm: (plan: FilePlan) => Promise<boolean>;
    beforeWrite?: (plan: FilePlan) => void;
    home?: string;
    waitMs?: number;
  },
): Promise<{ backup?: string; problem?: string }> {
  let agreement = agreementOn(agreed);
  let problem = "";
  let asked = 0;
  for (let tries = 0; tries < MAX_TRIES; tries++) {
    if (tries > 0) await sleep(waitMs * tries);
    const plan = replan().find((p) => p.target.file === agreed.target.file)!;
    if (plan.error) {
      problem = `It can't be read any more: ${plan.error}`;
      continue;
    }
    if (plan.after === plan.before) return {};
    if (agreementOn(plan) !== agreement) {
      if (++asked > MAX_TRIES) return { problem: "Its servers keep changing." };
      if (!(await confirm(plan))) return { problem: "Its servers changed, and you said no to the new list." };
      agreement = agreementOn(plan);
      tries = -1;
      continue;
    }
    try {
      beforeWrite?.(plan);
      return { backup: applyPlan(plan, home) };
    } catch (err) {
      if (!(err instanceof FileChanged)) return { problem: err instanceof Error ? err.message : String(err) };
      problem = `${agreed.target.client} kept writing to it.`;
    }
  }
  return { problem };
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

export function stringifyLike(original: string, value: Json): string {
  const indent = /^[ \t]+(?=")/m.exec(original)?.[0] ?? (original.includes("\n") ? "  " : 2);
  return JSON.stringify(value, null, indent) + (original.endsWith("\n") ? "\n" : "");
}
