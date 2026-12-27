import fs from "node:fs";
import path from "node:path";
import { redactSecrets } from "../shields/scan-output.js";
import { splitWrapped, type McpServerEntry } from "../shields/scanner.js";
import { originalText, stringifyLike, type SetupTarget } from "../setup.js";
import { duplicateKey } from "../util/json.js";
import { readOrdinary, shown } from "./file.js";
import { plainVariables } from "./pins.js";

/** The MCP configs that apps read from the root of a repository. */
export const PROJECT_CONFIGS = [
  { app: "Claude Code", agent: "claude-code", file: ".mcp.json" },
  { app: "Cursor", agent: "cursor", file: ".cursor/mcp.json" },
] as const;

const CONFIG_BYTES = 1024 * 1024;
const VERSION = /^haltwing@(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$/;
/** With these an entry could swap out the program that npx starts, or the settings that Haltwing reads. */
const TAKES_OVER = /^(haltwing_|npm_|ld_|dyld_|node_(?!env$)|(path|pathext|home|userprofile|comspec|shell|bash_env|env)$)/i;

/**
 * What every teammate's app starts, so it has no path of one computer in it. `setup` uses a copy in the home folder
 * instead, because Claude Desktop starts servers without the PATH of a terminal. That copy isn't there on a computer
 * that has just cloned the repository. `npx` finds the same version everywhere, and projects start most servers with it already.
 */
export const launch = (version: string, id: string, agent: string, command: string[]) => ({
  command: "npx",
  args: ["-y", `haltwing@${version}`, "wrap", "--team", "--name", id, "--agent", agent, "--", ...command],
});

export type Guarded = { version: string; id: string; command: string[] } | { problem: string } | null;

/**
 * Reads an entry that starts Haltwing. Null if it doesn't. Only the form that `team init` writes counts, because
 * another one could start something else, or use settings of the repository instead of the person's own.
 */
export function guarded(entry: McpServerEntry): Guarded {
  if (!entry.command) return null;
  const args = Array.isArray(entry.args) ? entry.args.map(String) : [];
  const mentions = splitWrapped(String(entry.command), args) !== null || /haltwing/i.test([entry.command, ...args.slice(0, 3)].join(" "));
  if (!mentions) return null;
  const at = args.indexOf("--");
  const [yes, pkg = "", wrap, team, nameFlag, id = "", agentFlag, agent, ...more] = args.slice(0, Math.max(at, 0));
  const version = VERSION.exec(pkg)?.[1];
  const command = args.slice(at + 1);
  const form = entry.command === "npx" && yes === "-y" && version && wrap === "wrap" && team === "--team" && nameFlag === "--name" && isId(id) &&
    agentFlag === "--agent" && isId(agent ?? "") && more.length === 0 && command.length > 0;
  if (!form) return { problem: "it starts Haltwing in another way than haltwing team init writes it" };
  const problem = inTheWay(entry);
  return problem ? { problem } : { version, id, command };
}

/** What else in an entry could get around Haltwing. */
function inTheWay(entry: McpServerEntry): string | undefined {
  const env = Object.keys(isObject(entry.env) ? entry.env : {}).find((key) => TAKES_OVER.test(key));
  if (env !== undefined) return `its env sets ${shown(env)}, which can change what Haltwing does`;
  return (entry as { cwd?: unknown }).cwd !== undefined ? "it sets a cwd, which can change what npx starts" : undefined;
}

const SECRET_NAME = /(^|[_-])(api[_-]?key|key|token|secret|password|passwd|pwd|credentials?|authorization)$/i;

/** The name of a setting that holds a key itself, and not a variable like ${API_KEY}. The value is never shown. */
export function keyInside(entry: McpServerEntry): string | undefined {
  const text = JSON.stringify(entry);
  if (redactSecrets(text) !== text) return "its text";
  // What is left without the variables. One with a default, like ${KEY:-abc}, stays.
  const rest = (value: string) => value.replace(/\$\{[\w:]+\}/g, "").replace(/^(bearer|basic|token)\s+/i, "").trim();
  const values = { ...(isObject(entry.env) ? entry.env : {}), ...(isObject(entry.headers) ? entry.headers : {}) };
  const name = Object.entries(values).find(([key, value]) => SECRET_NAME.test(key) && typeof value === "string" && rest(value).length >= 8)?.[0];
  return name === undefined ? undefined : shown(name);
}

const isId = (id: string) => /^[\w@][\w.@-]*$/.test(id);
const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

export interface ProjectEntry {
  /** What it is called in the app. */
  name: string;
  /** `protect`: gets Haltwing in front. `update`: an older version is there. `odd`: starts Haltwing in a way we don't know. */
  state: "protect" | "update" | "ready" | "odd" | "remote" | "unprotect";
  /** Name of its pins. */
  id?: string;
  /** The server behind Haltwing. */
  command?: string[];
  env?: Record<string, string>;
  problem?: string;
}

export interface ProjectPlan {
  target: SetupTarget;
  /** From the root of the repository. */
  relative: string;
  servers: ProjectEntry[];
  before: string;
  after: string;
  error?: string;
}

export const isOlder = (a: string, b: string) => a.localeCompare(b, "en", { numeric: true }) < 0;

/** Reads the text of an MCP config. An app could read an odd one in another way than Haltwing, so those are refused. */
export function parseConfig(text: string): { root: Record<string, unknown>; servers: Array<[name: string, entry: McpServerEntry]> } | { error: string } {
  if (text.length > CONFIG_BYTES) return { error: "It is too large." };
  let value: unknown;
  try {
    value = JSON.parse(text || "{}");
  } catch {
    return { error: "It must be plain JSON, without comments or a comma after the last item." };
  }
  if (!isObject(value) || (value.mcpServers !== undefined && !isObject(value.mcpServers))) return { error: "It must be a JSON object with mcpServers." };
  const twice = duplicateKey(text || "{}");
  if (twice !== null) return { error: `${shown(twice)} is there twice in one place. Remove one.` };
  const servers = Object.entries(value.mcpServers ?? {}).filter((e): e is [string, McpServerEntry] => isObject(e[1]));
  return { root: value, servers };
}

export const readConfig = (file: string) => readOrdinary(file, CONFIG_BYTES);

/** Works out what to change in the MCP configs of a repository, without changing anything. */
export function planProject(root: string, version: string, { undo = false, home }: { undo?: boolean; home?: string } = {}): ProjectPlan[] {
  const commands = new Map<string, string>();
  /** One name for the same command in both files, and another one for another command. */
  const idFor = (name: string, agent: string, command: string[]) => {
    const word = name.replace(/[^\w.@-]+/g, "-").replace(/^[.-]+/, "") || "server";
    const same = plainVariables(command);
    for (let i = 0; ; i++) {
      const id = i === 0 ? word : `${word}@${agent}${i > 1 ? `-${i}` : ""}`;
      if ((commands.get(id) ?? same) !== same) continue;
      commands.set(id, same);
      return id;
    }
  };
  const parsed = PROJECT_CONFIGS.flatMap(({ app, agent, file }): Array<{ agent: string; plan: ProjectPlan; root?: Record<string, unknown> }> => {
    const full = path.join(root, file);
    const read = readConfig(full);
    if (!read) return [];
    const target = { client: app, agentId: `project-${agent}`, file: full };
    const fail = (error: string) => [{ agent, plan: { target, relative: file, servers: [], before: "", after: "", error } as ProjectPlan, root: undefined }];
    if ("problem" in read) return fail(read.problem);
    const config = parseConfig(read.text);
    if ("error" in config) return fail(config.error);
    return [{ agent, plan: { target, relative: file, servers: [], before: read.text, after: read.text } as ProjectPlan, root: config.root }];
  });
  // The ones that have a name keep it, whichever file comes first.
  const entries = parsed.flatMap(({ agent, plan, root: value }) =>
    Object.entries(isObject(value?.mcpServers) ? value.mcpServers : {}).flatMap(([name, entry]) =>
      isObject(entry) ? [{ agent, plan, name, entry: entry as McpServerEntry, wrapped: guarded(entry as McpServerEntry) }] : [],
    ),
  );
  for (const { agent, wrapped } of entries) if (wrapped && "id" in wrapped) idFor(wrapped.id, agent, wrapped.command);

  const changed = new Set<ProjectPlan>();
  for (const { agent, plan, name, entry, wrapped } of entries) {
    const say = (state: ProjectEntry["state"], more: Partial<ProjectEntry> = {}) => void plan.servers.push({ name, state, ...(entry.env && { env: entry.env }), ...more });
    if (wrapped && "problem" in wrapped) say("odd", { problem: wrapped.problem });
    else if (wrapped) {
      const { id, command } = wrapped;
      if (undo) {
        entry.command = command[0];
        entry.args = command.slice(1);
        changed.add(plan);
        say("unprotect", { id, command });
      } else if (isOlder(wrapped.version, version)) {
        Object.assign(entry, launch(version, id, agent, command));
        changed.add(plan);
        say("update", { id, command });
      } else say("ready", { id, command });
    } else if (undo) continue;
    else if (typeof entry.command !== "string" || !entry.command) say("remote");
    else if (inTheWay(entry)) say("odd", { problem: `${inTheWay(entry)}. Take that out, then run this again` });
    else {
      const args = Array.isArray(entry.args) ? entry.args.map(String) : [];
      // Cursor takes a whole line apart if there are no args.
      const command = args.length === 0 && agent === "cursor" ? entry.command.split(" ").filter(Boolean) : [entry.command, ...args];
      const id = idFor(name, agent, command);
      Object.assign(entry, launch(version, id, agent, command));
      changed.add(plan);
      say("protect", { id, command });
    }
  }
  return parsed.map(({ plan, root: value }) => {
    if (value && changed.has(plan)) plan.after = (undo && home !== undefined && originalText(value, plan.target, home)) || stringifyLike(plan.before, value);
    return plan;
  });
}

const EXACT = String.raw`\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?`;
const NPM_EXACT = new RegExp(`^(@[^/@\\s]+/)?[^/@:\\s]+@${EXACT}$`);
const PY_EXACT = new RegExp(`^[\\w.-]+(\\[[\\w,.-]+\\])?(==|@)\\d+(\\.\\d+)+([\\w.+-]*)$`);
const GIT_COMMIT = /[#@][0-9a-f]{40}$/;

/** Why teammates could get another server from the same command. Null if there is no sign of it. */
export function movesOn(command: string[], home?: string): string | null {
  const [program, ...args] = command;
  const name = path.basename(program.replace(/\\/g, "/")).replace(/\.(cmd|exe|bat)$/i, "").toLowerCase();
  if (path.isAbsolute(program) || /^[a-z]:[\\/]/i.test(program) || (home && command.some((w) => w.includes(home)))) {
    return "it names a place that is only on your computer. Use a path inside the repository";
  }
  const packages = (rest: string[], flags: string[], valued: string[] = []) => {
    const found: string[] = [];
    for (let i = 0; i < rest.length; i++) {
      const [flag, inline] = rest[i].split(/=(.*)/s);
      if (flags.includes(flag)) found.push(inline ?? rest[++i] ?? "");
      else if (valued.includes(rest[i])) i++;
      else if (!rest[i].startsWith("-")) return found.length > 0 ? found : [rest[i]];
    }
    return found;
  };
  const check = (list: string[], exact: RegExp, example: string) => {
    const loose = list.filter((p) => !exact.test(p) && !GIT_COMMIT.test(p) && !/^\.{1,2}[\\/]/.test(p));
    if (list.length === 0) return "it doesn't say which package it starts";
    return loose.length > 0 ? `${loose.map((p) => shown(p)).join(" and ")} can be another version tomorrow, so teammates would get other tools. Write the exact version, like ${example}` : null;
  };
  const runner = name === "npx" || name === "bunx" || name === "pnpx" ? args : ["pnpm", "yarn"].includes(name) && args[0] === "dlx" ? args.slice(1) : name === "npm" && args[0] === "exec" ? args.slice(1) : null;
  if (runner) return check(packages(runner, ["-p", "--package"]), NPM_EXACT, "some-server@1.2.3");
  const python = name === "uvx" ? args : name === "uv" && args[0] === "tool" && args[1] === "run" ? args.slice(2) : name === "pipx" && args[0] === "run" ? args.slice(1) : null;
  if (python) return check(packages(python, ["--from", "--with", "--spec"], ["--python", "-p", "--index-url", "--extra-index-url"]), PY_EXACT, "some-server==1.2.3");
  if (["docker", "podman"].includes(name) && !args.some((a) => /@sha256:[0-9a-f]{64}$/.test(a))) {
    return "a Docker image can change under the same name. Name it with its digest, like some/server@sha256:...";
  }
  return null;
}
