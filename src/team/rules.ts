import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { cutLine, hideSecrets, hideNamedSecrets, type ExtraMatch, type ExtraRules } from "../shields/policy.js";
import type { PolicyRule } from "../types.js";
import { stringsIn } from "../util/json.js";
import { find, foldersUpToRoot, isOwnFolder, normalize, projectFolders, readOrdinary, readTeamFile, shown, TEAM_DIR, TEAM_FILE, TEAM_LOCK, type TeamCaps, type TeamRule } from "./file.js";
import { LOCK_BYTES, NOT_PINNED, parseLock, sameCommand, SharedPins, type SharedServer } from "./pins.js";

/** What the team files of one project add to a person's own settings. */
export interface Team {
  /** The folder's name, to show. */
  project: string;
  files: string[];
  rules: TeamRules;
  /** The lowest of all files. */
  caps: TeamCaps;
  /** Set if a file is there and can't be used. Then no call may go through, because nobody knows what the team wanted to stop. */
  problem?: string;
  /** What the agent hears about that. Nothing from the files is in it. */
  refusal?: string;
  /** For a server that the project itself starts through Haltwing. */
  server?: ProjectServer;
}

/** A server from the MCP config of a repository. */
export interface ProjectServer {
  /** Its name for this person's own pins. Two projects can both have a "db". */
  id: string;
  pins?: SharedPins;
  /** Set if the project didn't agree on its tools. Then it stays closed. */
  closed?: string;
}

/** A pattern takes no time worth mentioning, but a huge call and a full file together could. */
const TIME_LIMIT_MS = 1000;
const MAX_LINES = 8;

const quote = (note: string) =>
  shown(note.trim().replace(/\.$/, ""), 200).slice(1, -1).replace(/[`\p{Quotation_Mark}\u2032-\u2037\u02BA\u02EE]/gu, "'");

/** The words of the file, marked as such wherever a person or an agent reads them. The quotes can't be closed from inside. */
export const describeTeamRule = ({ note }: Pick<TeamRule, "note">) =>
  `Rule from this project's team file${note.trim() ? `. Its author wrote: "${quote(note)}"` : ""}`;

const asPolicyRule = (rule: TeamRule): PolicyRule => ({
  id: `team:${rule.id}`,
  action: rule.action,
  description: describeTeamRule(rule),
  toolPattern: rule.tool.join(", "),
  severity: "high",
  fromTeam: true,
});

export class TeamRules implements ExtraRules {
  private readonly all: Array<{ rule: PolicyRule; tool: string[]; text: string[] }>;

  constructor(rules: TeamRule[], private readonly timeLimitMs = TIME_LIMIT_MS) {
    this.all = rules.map((rule) => ({ rule: asPolicyRule(rule), tool: rule.tool, text: rule.text }));
  }

  public get count(): number {
    return this.all.length;
  }

  /** Throws if it takes too long, and then the call is refused. */
  public match(toolNames: string[], texts: string[], args: unknown): ExtraMatch[] {
    if (this.all.length === 0) return [];
    const end = performance.now() + this.timeLimitMs;
    const names = toolNames.map(normalize);
    const bodies = [...new Set(texts)].map(normalize);
    const found = (where: string[], pattern: string) =>
      where.some((text) => {
        if (performance.now() > end) throw new Error("The rules in this project's team file took too long");
        return find(text, pattern) !== null;
      });
    let safe: string[] | undefined;
    let left = MAX_LINES;
    return this.all.flatMap(({ rule, tool, text }) => {
      if (!tool.some((pattern) => found(names, pattern))) return [];
      const hit = text.find((pattern) => found(bodies, pattern));
      if (text.length > 0 && hit === undefined) return [];
      const lines: string[] = [];
      if (left-- > 0) {
        if (hit === undefined) lines.push(`[${rule.id}] the tool's name: ${cutLine(toolNames[0], 100)}`);
        else lines.push(`[${rule.id}] ${excerpt((safe ??= safeTexts(args)), hit)}`);
      }
      return [{ rule, lines }];
    });
  }
}

/** The call as a person may see it: the same texts, without the secrets. */
function safeTexts(args: unknown): string[] {
  const value = JSON.parse(JSON.stringify(args ?? {}, hideNamedSecrets) ?? "null") as unknown;
  const strings = stringsIn(value).map(hideSecrets);
  return [...strings, strings.join("\n"), hideSecrets(JSON.stringify(value))].map((text) => text.replace(/\s+/g, " "));
}

function excerpt(texts: string[], pattern: string): string {
  for (const text of texts) {
    const at = find(text.toLowerCase(), pattern);
    if (!at) continue;
    const [before, after] = [text.slice(Math.max(0, at.start - 40), at.start), text.slice(at.end, at.end + 60)];
    return `${at.start > 40 ? "..." : ""}${cutLine(before, 200)}${cutLine(text.slice(at.start, at.end), 120)}${cutLine(after, 300)}${at.end + 60 < text.length ? "..." : ""}`.trim();
  }
  return "one place matches, but is hidden here because it looks like a secret";
}

/** The server that Haltwing was started for, by an entry in the MCP config of a repository. */
export interface Started {
  name: string;
  command: string[];
}

function findServer(dirs: string[], { name, command }: Started): { server: ProjectServer; problems: string[]; broken?: string } {
  const problems: string[] = [];
  let broken: string | undefined;
  const same: Array<{ dir: string; server: SharedServer }> = [];
  let other = false;
  let home: string | undefined;
  for (const dir of dirs) {
    const file = path.join(dir, TEAM_LOCK);
    const read = readOrdinary(file, LOCK_BYTES);
    if (!read) continue;
    const { lock, problems: found } = "problem" in read ? { problems: [read.problem] } : parseLock(read.text);
    if (!lock) {
      problems.push(`${shown(file, 300)}: ${found.join(" ")}`);
      broken ??= file;
      continue;
    }
    home ??= dir;
    const server = lock.get(name);
    if (!server) continue;
    if (sameCommand(server.command, command, dir)) same.push({ dir, server });
    else other = true;
  }
  const dir = same[0]?.dir ?? home ?? dirs[0] ?? process.cwd();
  const id = `${name}@${path.basename(dir).replace(/[^\w.-]+/g, "-").slice(0, 40) || "project"}-${crypto.createHash("sha256").update(dir).digest("hex").slice(0, 6)}`;
  const closed =
    same.length > 0 ? undefined
    : other ? `The project agreed on the tools of ${shown(name)} for another command than the one that is started now, so it stays closed. If the new command is right, a maintainer runs npx haltwing team pin and commits ${TEAM_LOCK}.`
    : NOT_PINNED(name);
  return { server: { id, ...(closed ? { closed } : { pins: new SharedPins(same.map((s) => s.server)) }) }, problems, broken };
}

/**
 * Every team file that counts for these folders, all together. Null if there is none, unless a project's own MCP
 * config started this: then there has to be one.
 */
export function loadTeam(folders = projectFolders(), started?: Started): Team | null {
  const real = folders.map((dir) => {
    try {
      return fs.realpathSync(dir);
    } catch {
      return dir;
    }
  });
  // All of them count, so that one in a subfolder can't replace the one above it.
  const dirs = [...new Set(real.flatMap(foldersUpToRoot))].filter((dir) => !isOwnFolder(dir));
  const candidates = dirs.map((dir) => path.join(dir, TEAM_FILE));
  const files: string[] = [];
  const rules: TeamRule[] = [];
  const caps: TeamCaps = {};
  const problems: string[] = [];
  let broken: string | undefined;
  for (const file of candidates) {
    const read = readTeamFile(file);
    if (!read) continue;
    files.push(file);
    if (!read.team) {
      broken ??= file;
      problems.push(`${shown(file, 300)}: ${read.problems.join(" ")}`);
      continue;
    }
    rules.push(...read.team.rules);
    for (const key of ["maxSpendUsdPerHour", "maxSpendUsdPerDay"] as const) {
      const cap = read.team.caps[key];
      if (cap !== undefined) caps[key] = Math.min(cap, caps[key] ?? Infinity);
    }
  }
  const found = started && findServer(dirs, started);
  problems.push(...(found?.problems ?? []));
  broken ??= found?.broken;
  if (files.length === 0 && !started) return null;
  const missing = files.length === 0 && problems.length === 0;
  if (missing) problems.push(`This server was started for a project, but there is no ${TEAM_FILE} in it, or the app doesn't say which project is open.`);
  const at = broken ?? files[0];
  const project = shown(path.basename(at ? path.dirname(path.dirname(at)) : (dirs[0] ?? "")) || "/", 60).slice(1, -1);
  return {
    project, files, rules: new TeamRules(rules), caps,
    ...(problems.length > 0 && { problem: problems.join(" "), refusal: missing ? NO_TEAM_FILE : BROKEN_TEAM_FILE }),
    ...(found && { server: found.server }),
  };
}

/** For the agent, so nothing from the file itself is in it. */
export const BROKEN_TEAM_FILE =
  `HALTWING BLOCKED: This project's ${TEAM_DIR} folder has a mistake in it, so Haltwing refuses every tool call here. Nothing was sent to the server. ` +
  "Tell the user to run `npx haltwing team check` in the project folder. It says what to fix. Then they restart this app.";

const NO_TEAM_FILE =
  `HALTWING BLOCKED: This server belongs to a project with Haltwing rules, and Haltwing can't find that project's ${TEAM_FILE}, so it refuses every tool call. Nothing was sent to the server. ` +
  "Tell the user to open the project folder in this app, or to restore the file.";
