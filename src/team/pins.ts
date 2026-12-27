import crypto from "node:crypto";
import os from "node:os";
import path from "node:path";
import type { ListPage } from "../shields/schema-pin.js";
import type { McpToolDefinition } from "../types.js";
import { duplicateKey } from "../util/json.js";
import { shown, TEAM_LOCK } from "./file.js";

/** What the project agreed a tool looks like. */
export interface SharedTool {
  /** As text, so that a reviewer sees what the agent would read. */
  description: string;
  /** Hash of everything else that is pinned: name, title, inputs, outputs and annotations. */
  sha256: string;
}

export interface SharedServer {
  /** The command behind Haltwing, as it is in the MCP config, with variables like ${DB_URL} left in. */
  command: string[];
  /** The system it was pinned on, because some servers have other tools elsewhere. */
  pinnedOn?: string;
  /** Null if the tools depend on who uses it. Then only each person's own pins count. */
  tools: Map<string, SharedTool> | null;
}

export type SharedLock = Map<string, SharedServer>;

export const LOCK_BYTES = 4 * 1024 * 1024;
const SYSTEMS: Record<string, string> = { darwin: "macOS", linux: "Linux", win32: "Windows" };
export const systemName = (platform: string) => SYSTEMS[platform] ?? platform;

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** Same everywhere. Sorting by the language of a computer, as `localeCompare` does, would give teammates other hashes. */
export function stableJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return `[${value.map(stableJson).join(",")}]`;
  const entries = Object.entries(value).filter(([, v]) => v !== undefined).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${stableJson(v)}`).join(",")}}`;
}

export function sharedToolOf(tool: McpToolDefinition): SharedTool {
  const { name, title, inputSchema, outputSchema, annotations } = tool;
  const rest = stableJson({ name, title: title ?? null, inputSchema: inputSchema ?? {}, outputSchema: outputSchema ?? null, annotations: annotations ?? null });
  return { description: (tool.description ?? "").trim(), sha256: crypto.createHash("sha256").update(rest).digest("hex") };
}

export function parseLock(raw: string): { lock?: SharedLock; problems: string[] } {
  if (Buffer.byteLength(raw) > LOCK_BYTES) return { problems: ["It is larger than 4 MB."] };
  let value: unknown;
  try {
    value = JSON.parse(raw.replace(/^\uFEFF/, ""));
  } catch {
    return { problems: ["It isn't valid JSON. After a merge conflict, take one side and run: npx haltwing team pin"] };
  }
  const twice = duplicateKey(raw.replace(/^\uFEFF/, ""));
  if (twice !== null) return { problems: [`${shown(twice)} is there twice in one place.`] };
  if (!isObject(value)) return { problems: ["It must be a JSON object."] };
  if (typeof value.version === "number" && value.version > 1) return { problems: ["It is made for a newer Haltwing. Update with: npx haltwing@latest setup"] };
  const problems: string[] = [];
  const onlyKeys = (object: Record<string, unknown>, known: string[], where: string) => {
    const other = Object.keys(object).find((k) => !known.includes(k));
    if (other !== undefined) problems.push(`${where}: ${shown(other)} doesn't belong there.`);
  };
  if (value.version !== 1) problems.push('It needs "version": 1.');
  onlyKeys(value, ["version", "servers"], "At the top");
  const lock: SharedLock = new Map();
  if (!isObject(value.servers)) return { problems: [...problems, '"servers" must be an object.'] };
  for (const [name, server] of Object.entries(value.servers)) {
    const where = `Server ${shown(name)}`;
    if (!isObject(server)) {
      problems.push(`${where} must be an object.`);
      continue;
    }
    onlyKeys(server, ["command", "pinnedOn", "perPerson", "tools"], where);
    const { command, pinnedOn, perPerson, tools } = server;
    if (!Array.isArray(command) || command.length === 0 || !command.every((w) => typeof w === "string")) problems.push(`${where} needs a "command", a list of texts.`);
    if (pinnedOn !== undefined && typeof pinnedOn !== "string") problems.push(`${where}: "pinnedOn" must be text.`);
    if ((perPerson === true) === (tools !== undefined) || (perPerson !== undefined && perPerson !== true)) problems.push(`${where} needs either "tools" or "perPerson": true.`);
    const pinned = new Map<string, SharedTool>();
    if (tools !== undefined && !isObject(tools)) problems.push(`${where}: "tools" must be an object.`);
    for (const [tool, pin] of Object.entries(isObject(tools) ? tools : {})) {
      if (!isObject(pin) || typeof pin.description !== "string" || typeof pin.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(pin.sha256)) {
        problems.push(`${where}: the pin of ${shown(tool)} is not complete.`);
        continue;
      }
      onlyKeys(pin, ["description", "sha256"], `${where}, tool ${shown(tool)}`);
      pinned.set(tool, { description: pin.description, sha256: pin.sha256 });
    }
    lock.set(name, { command: (command ?? []) as string[], pinnedOn: pinnedOn as string | undefined, tools: perPerson === true ? null : pinned });
  }
  return problems.length > 0 ? { problems: problems.slice(0, 10) } : { lock, problems };
}

/** In a fixed order, and with everything written out that a reviewer could not see. */
export function writeLock(lock: SharedLock): string {
  const sorted = <T>(map: Map<string, T>) => [...map].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  const servers = sorted(lock).map(([name, { command, pinnedOn, tools }]) => [
    name,
    { command, ...(tools ? { pinnedOn, tools: Object.fromEntries(sorted(tools).map(([tool, { description, sha256 }]) => [tool, { description, sha256 }])) } : { perPerson: true }) },
  ]);
  const text = JSON.stringify({ version: 1, servers: Object.fromEntries(servers) }, null, 2);
  return `${text.replace(/(?!\n)[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\u034F\u115F\u1160\u2800\u3164\uFFA0]/gu, (c) => [...Array(c.length).keys()].map((i) => `\\u${c.charCodeAt(i).toString(16).padStart(4, "0")}`).join(""))}\n`;
}

/** Whether an app got `actual` from `written`, by filling in variables or the way to a file. */
function sameWord(written: string, actual: string, root: string): boolean {
  if (written === actual) return true;
  // Cursor writes out paths that start with a dot or a tilde.
  if (/^\.{1,2}([\\/]|$)/.test(written) && path.isAbsolute(actual)) return path.resolve(actual) === path.resolve(root, written);
  if (/^~[\\/]/.test(written) && path.isAbsolute(actual)) return path.resolve(actual) === path.join(os.homedir(), written.slice(2));
  const parts = written.split(/\$\{[^}]*\}/);
  if (parts.length === 1) return false;
  const [first, last] = [parts[0], parts.at(-1)!];
  if (actual.length < first.length + last.length || !actual.startsWith(first) || !actual.endsWith(last)) return false;
  let at = first.length;
  for (const part of parts.slice(1, -1)) {
    const found = actual.indexOf(part, at);
    if (found < 0) return false;
    at = found + part.length;
  }
  return at <= actual.length - last.length;
}

export const sameCommand = (written: string[], actual: string[], root = "/") =>
  written.length === actual.length && written.every((word, i) => sameWord(word, actual[i], root));

/** As written, except that the apps write variables in different ways: ${NAME} and ${env:NAME}. */
export const plainVariables = (command: string[]) => JSON.stringify(command.map((word) => word.replace(/\$\{env:([^}]*)\}/g, "${$1}")));

export const sameText = (a: string[], b: string[]) => plainVariables(a) === plainVariables(b);

/** What differs between two versions of a tool, in plain words. Null if nothing does. */
export function changeOf(before: SharedTool, now: SharedTool): string | null {
  if (before.description !== now.description) return before.sha256 === now.sha256 ? "its description changed" : "its description and its inputs or settings changed";
  return before.sha256 === now.sha256 ? null : "its inputs or settings changed";
}

/** Compares the tools of one server with what the project agreed on. It only ever says no. */
export class SharedPins {
  /** Tools seen so far, by the cursor of the page that follows. */
  private readonly unfinished = new Map<string, string[]>();

  constructor(private readonly servers: SharedServer[]) {}

  public has(tool: string): boolean {
    return this.servers.every(({ tools }) => tools === null || tools.has(tool));
  }

  /** Empty if the list is what was agreed. */
  public differences(tools: McpToolDefinition[], page: ListPage = {}): string[] {
    const earlier = page.cursor === undefined ? [] : this.unfinished.get(page.cursor);
    const names = [...(earlier ?? []), ...tools.map((t) => t.name)];
    if (page.nextCursor !== undefined) {
      if (this.unfinished.size >= 50) this.unfinished.delete(this.unfinished.keys().next().value!);
      this.unfinished.set(page.nextCursor, names);
    }
    const complete = page.nextCursor === undefined && earlier !== undefined;
    const found = this.servers.flatMap(({ tools: pinned }) => {
      if (pinned === null) return [];
      const other = tools.flatMap((tool) => {
        const pin = pinned.get(tool.name);
        const change = pin ? changeOf(pin, sharedToolOf(tool)) : "it is new";
        return change ? [`${shown(tool.name, 60)}: ${change}`] : [];
      });
      const seen = new Set(names);
      const gone = complete ? [...pinned.keys()].filter((name) => !seen.has(name)).map((name) => `${shown(name, 60)}: it is gone`) : [];
      return [...other, ...gone];
    });
    return [...new Set(found)];
  }

  /** Whether there is an agreement at all, and not only the word that everyone has their own tools. */
  public get agreed(): boolean {
    return this.servers.some((s) => s.tools !== null);
  }

  /** Said with a difference, because an honest one often comes from here. */
  public get elsewhere(): string {
    const from = this.servers.find((s) => s.tools && s.pinnedOn && s.pinnedOn !== process.platform)?.pinnedOn;
    return from ? ` The project pinned them on ${shown(systemName(from), 20).slice(1, -1)} and this is ${systemName(process.platform)}, where the server may have other tools.` : "";
  }
}

export const NOT_PINNED = (name: string) =>
  `This project hasn't agreed on the tools of ${shown(name)} yet, so it stays closed. A maintainer runs npx haltwing team pin and commits ${TEAM_LOCK}.`;
