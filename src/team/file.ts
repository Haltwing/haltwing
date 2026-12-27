import fs from "node:fs";
import path from "node:path";
import { haltwingHome } from "../shields/operator.js";
import { showHidden } from "../shields/policy.js";
import { duplicateKey } from "../util/json.js";

/**
 * What a team shares by committing it to its repository. Anyone can write a repository, so none of it is
 * trusted: it can add rules that hold or refuse a call, lower a spend cap, and close a server whose tools differ, and nothing else.
 */
export const TEAM_DIR = ".haltwing";
/** The rules and caps. */
export const TEAM_FILE = `${TEAM_DIR}/config.json`;
/** The tools of the MCP servers that the project uses. */
export const TEAM_LOCK = `${TEAM_DIR}/lock.json`;

export interface TeamRule {
  id: string;
  action: "deny" | "require_approval";
  /** One of these has to be in the tool's name. */
  tool: string[];
  /** If there are any, one of them has to be in the call as well. */
  text: string[];
  note: string;
}

export interface TeamCaps {
  maxSpendUsdPerHour?: number;
  maxSpendUsdPerDay?: number;
}

export interface TeamFile {
  rules: TeamRule[];
  caps: TeamCaps;
}

export const LIMITS = { bytes: 64 * 1024, rules: 50, patterns: 10, patternLength: 200, noteLength: 200 };
const CAPS = ["maxSpendUsdPerHour", "maxSpendUsdPerDay"] as const;
const ID = /^[a-z0-9][a-z0-9_-]{0,49}$/i;

/** Text from the file or its folder, safe to print: in one line, short, and with nothing a terminal or a CI log acts on. */
export function shown(value: unknown, max = 80): string {
  const text = showHidden((typeof value === "string" ? value : (JSON.stringify(value) ?? "nothing")).slice(0, 2 * max).replace(/\s+/g, " "));
  return `'${(text.length > max ? `${text.slice(0, max)}...` : text).replace(/['"]/g, "`").replace(/##\[/g, "## [").replace(/::/g, ": :")}'`;
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** Capitals and the amount of white space don't count. */
export const normalize = (text: string) => text.toLowerCase().replace(/\s+/g, " ");

/**
 * Finds a pattern anywhere in a text that is normalized already, and returns where, or null. A `*` stands for anything.
 * Taking the first place for each part is always right, so nothing is tried twice and a pattern can't be made slow, as a regular expression can.
 */
export function find(text: string, pattern: string): { start: number; end: number } | null {
  let start = -1;
  let end = 0;
  for (const part of pattern.split("*")) {
    if (!part) continue;
    const at = text.indexOf(part, end);
    if (at < 0) return null;
    if (start < 0) start = at;
    end = at + part.length;
  }
  return { start: Math.max(0, start), end };
}

/** Everything that is wrong with the file, in plain words. Empty if it can be used. */
export function parseTeamFile(raw: string): { team?: TeamFile; problems: string[] } {
  if (Buffer.byteLength(raw) > LIMITS.bytes) return { problems: [`It is larger than ${LIMITS.bytes / 1024} KB. Make it smaller.`] };
  const text = raw.replace(/^\uFEFF/, "");
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return { problems: ["It isn't valid JSON. Look for a missing comma or quote, a comma after the last item, or a comment."] };
  }
  if (!isObject(value)) return { problems: ["It must be a JSON object, so start with { and end with }."] };
  // Another reader would see one of the two, and Haltwing the other.
  const twice = duplicateKey(text);
  if (twice !== null) return { problems: [`${shown(twice)} is there twice in one place. Remove one.`] };
  if (typeof value.version === "number" && Number.isInteger(value.version) && value.version > 1) {
    return { problems: ["It is made for a newer Haltwing. Update with: npx haltwing@latest setup"] };
  }

  const problems: string[] = [];
  if (value.version !== 1) problems.push('It needs "version": 1.');
  const onlyKeys = (object: Record<string, unknown>, known: readonly string[], where: string) => {
    for (const key of Object.keys(object).filter((k) => !known.includes(k)).slice(0, 5)) {
      problems.push(`${where}: ${shown(key)} can't be set in a team file. It takes ${known.join(", ")}.`);
    }
  };
  onlyKeys(value, ["version", "rules", "caps"], "At the top");

  const rules: TeamRule[] = [];
  const list = value.rules ?? [];
  if (!Array.isArray(list)) problems.push('"rules" must be a list.');
  else if (list.length > LIMITS.rules) problems.push(`It has ${list.length} rules. The most is ${LIMITS.rules}.`);
  else {
    const ids = new Set<string>();
    list.forEach((rule: unknown, i) => {
      const id = isObject(rule) && typeof rule.id === "string" && ID.test(rule.id) ? rule.id : undefined;
      const name = id === undefined ? `Rule ${i + 1}` : `Rule ${i + 1} (${id})`;
      if (!isObject(rule)) return void problems.push(`${name} must be an object.`);
      if (id === undefined) problems.push(`${name} needs an id of up to 50 letters, digits, - and _.`);
      else if (ids.has(id.toLowerCase())) problems.push(`${name}: another rule has this id already.`);
      else ids.add(id.toLowerCase());
      onlyKeys(rule, ["id", "action", "tool", "text", "note"], name);
      const { action } = rule;
      if (action !== "deny" && action !== "require_approval") {
        problems.push(`${name}: action must be "require_approval" or "deny".${action === "allow" ? " A team file can only make things stricter." : ""}`);
      }
      const patterns = (key: "tool" | "text"): string[] => {
        const given = rule[key];
        const all: unknown[] = Array.isArray(given) ? given : [given];
        if (all.length === 0 || all.length > LIMITS.patterns) problems.push(`${name}: "${key}" takes 1 to ${LIMITS.patterns} texts.`);
        return all.slice(0, LIMITS.patterns).flatMap((item) => {
          if (typeof item !== "string" || item.length > LIMITS.patternLength) {
            problems.push(`${name}: "${key}" must be a text of up to ${LIMITS.patternLength} characters, or a list of them.`);
            return [];
          }
          const pattern = normalize(item).trim();
          // It would hold every call, which is more likely a mistake than meant.
          const empty = pattern.replace(/[*\s]/g, "") === "";
          if (empty && (key === "text" || pattern !== "*")) {
            problems.push(`${name}: "${key}" has nothing to look for.${key === "tool" ? ' For every tool, write "*".' : ' For every call to the tool, leave "text" out.'}`);
          }
          return [pattern];
        });
      };
      const tool = rule.tool === undefined ? void problems.push(`${name} needs a "tool". For every tool, write "*".`) : patterns("tool");
      const text = rule.text === undefined ? [] : patterns("text");
      const note = rule.note ?? "";
      if (typeof note !== "string" || note.length > LIMITS.noteLength) problems.push(`${name}: "note" must be a text of up to ${LIMITS.noteLength} characters.`);
      rules.push({ id: id ?? "", action: action as TeamRule["action"], tool: tool ?? [], text, note: String(note) });
    });
  }

  const caps: TeamCaps = {};
  const given = value.caps ?? {};
  if (!isObject(given)) problems.push('"caps" must be an object.');
  else {
    onlyKeys(given, CAPS, '"caps"');
    for (const key of CAPS) {
      if (given[key] === undefined) continue;
      if (typeof given[key] === "number" && Number.isFinite(given[key]) && given[key] > 0) caps[key] = given[key];
      else problems.push(`caps.${key} must be a number above 0, without quotes.`);
    }
  }
  return problems.length > 0 ? { problems } : { team: { rules, caps }, problems };
}

/** Reads a file of a repository. Null if there is none. One that is there and can't be read is a problem, and never the same as none. */
export function readOrdinary(file: string, maxBytes: number): { text: string } | { problem: string } | null {
  let fd: number;
  try {
    // A link could lead out of the repository, and a pipe would never end.
    if (fs.lstatSync(path.dirname(file)).isSymbolicLink()) return { problem: "Its folder must be an ordinary folder, not a link." };
    if (!fs.lstatSync(file).isFile()) return { problem: "It must be an ordinary file, not a folder or a link." };
    fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0));
  } catch (err) {
    const { code } = err as NodeJS.ErrnoException;
    return code === "ENOENT" || code === "ENOTDIR" ? null : { problem: `It can't be opened (${code ?? "unknown error"}). Check who may read it.` };
  }
  try {
    const buffer = Buffer.alloc(maxBytes + 1);
    let size = 0;
    for (let n = -1; n !== 0 && size < buffer.length; size += n) n = fs.readSync(fd, buffer, size, buffer.length - size, null);
    return { text: buffer.toString("utf8", 0, size) };
  } catch (err) {
    return { problem: `It can't be read (${(err as NodeJS.ErrnoException).code ?? "unknown error"}).` };
  } finally {
    fs.closeSync(fd);
  }
}

export function readTeamFile(file: string): { team?: TeamFile; problems: string[] } | null {
  const read = readOrdinary(file, LIMITS.bytes);
  return read && ("problem" in read ? { problems: [read.problem] } : parseTeamFile(read.text));
}

/** `.haltwing` in the home folder is a person's own, with their passcode and log. It is never a project's. */
export function isOwnFolder(dir: string): boolean {
  const real = (file: string) => {
    try {
      return fs.realpathSync(file);
    } catch {
      return path.resolve(file);
    }
  };
  return real(path.join(dir, TEAM_DIR)) === real(haltwingHome());
}

const exists = (file: string) => {
  try {
    fs.lstatSync(file);
    return true;
  } catch {
    return false;
  }
};

/** This folder and the ones above it, up to the root of its git repository. Outside of one, only the folder itself. */
export function foldersUpToRoot(from: string): string[] {
  const start = path.resolve(from);
  const folders: string[] = [];
  for (let dir = start; ; dir = path.dirname(dir)) {
    folders.push(dir);
    // In a worktree or a submodule it is a file.
    if (exists(path.join(dir, ".git"))) return folders;
    if (dir === path.dirname(dir)) return [start];
  }
}

/** Cursor puts commas between the folders, and a folder's name can hold one too. */
function splitFolders(list: string): string[] {
  const found: string[] = [];
  let part = "";
  for (const piece of list.split(",")) {
    part = part ? `${part},${piece}` : piece;
    if (!path.isAbsolute(part) || !exists(part)) continue;
    found.push(part);
    part = "";
  }
  return found;
}

/**
 * The folders of the project a proxy runs for. Claude Code starts it in the project and names that in
 * CLAUDE_PROJECT_DIR. Cursor starts it in the home folder and names the open folders. Claude Desktop names none.
 */
export function projectFolders(cwd = process.cwd(), env: NodeJS.ProcessEnv = process.env): string[] {
  const named = [env.CLAUDE_PROJECT_DIR ?? "", ...splitFolders(env.WORKSPACE_FOLDER_PATHS ?? "")];
  return [...new Set([cwd, ...named.filter((dir) => path.isAbsolute(dir))].map((dir) => path.resolve(dir)))];
}
