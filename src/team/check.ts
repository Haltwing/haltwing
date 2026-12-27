import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { annotation, redactSecrets } from "../shields/scan-output.js";
import { scanSuspiciousDescription } from "../shields/schema-pin.js";
import { find, foldersUpToRoot, isOwnFolder, parseTeamFile, readOrdinary, readTeamFile, shown, TEAM_DIR, TEAM_FILE, TEAM_LOCK, type TeamFile, type TeamRule } from "./file.js";
import { changeOf, LOCK_BYTES, parseLock, sameText, stableJson, writeLock, type SharedLock } from "./pins.js";
import { guarded, isOlder, keyInside, parseConfig, readConfig } from "./project.js";

type Read = NonNullable<ReturnType<typeof readTeamFile>>;

export interface Weakening {
  /** The team file, from the root of the repository. */
  file: string;
  rule?: string;
  message: string;
}

/** The label with which a maintainer lets a weaker state through. */
export const APPROVE_LABEL = "haltwing-approved";

const RANK = { require_approval: 1, deny: 2 };

/**
 * Whether everything that `old` finds is found by `now` as well. A star in `old` could be anything, so it only
 * counts where `now` has one too. When in doubt the answer is no.
 */
const covers = (now: string, old: string) => find(old, now) !== null;

/** What a call has to have: one of the tool texts, and one of the others if there are any. */
const pairs = (rule: TeamRule) => rule.tool.flatMap((tool) => (rule.text.length > 0 ? rule.text : [null]).map((text) => ({ tool, text })));

function whyWeaker(old: TeamRule, now: TeamRule[]): string | null {
  const coveredBy = (pair: { tool: string; text: string | null }, rules: TeamRule[]) =>
    rules.some(
      (rule) =>
        rule.tool.some((tool) => covers(tool, pair.tool)) &&
        (rule.text.length === 0 || (pair.text !== null && rule.text.some((text) => covers(text, pair.text!)))),
    );
  const strict = now.filter((rule) => RANK[rule.action] >= RANK[old.action]);
  for (const pair of pairs(old)) {
    if (coveredBy(pair, strict)) continue;
    if (coveredBy(pair, now)) return "It refused calls before, and now it only holds them for approval.";
    return `Nothing covers tool ${shown(pair.tool)}${pair.text === null ? "" : ` with the text ${shown(pair.text)}`} any more.`;
  }
  return null;
}

/** The folder whose `.haltwing` a file is in. */
const projectOf = (file: string) => path.posix.dirname(path.posix.dirname(file));

/** What the files in `before` stopped and the ones in `now` don't. The names are paths from the root of the repository. */
export function weakenings(before: Map<string, TeamFile>, now: Map<string, TeamFile>): Weakening[] {
  return [...before].flatMap(([file, old]) => {
    // A file further up counts in this folder too, so a rule may move there.
    const dir = projectOf(file);
    const above = [...now].filter(([other]) => {
      const from = projectOf(other);
      return from === "." || dir === from || dir.startsWith(`${from}/`);
    }).map(([, team]) => team);
    const rules = above.flatMap((team) => team.rules);
    const found: Weakening[] = [];
    for (const rule of old.rules) {
      const why = whyWeaker(rule, rules);
      if (why === null) continue;
      const still = now.get(file)?.rules.some((r) => r.id.toLowerCase() === rule.id.toLowerCase());
      found.push({ file, rule: rule.id, message: still ? `The rule ${rule.id} is weaker. ${why}` : `The rule ${rule.id} was removed. ${why}` });
    }
    for (const key of ["maxSpendUsdPerHour", "maxSpendUsdPerDay"] as const) {
      const cap = old.caps[key];
      if (cap === undefined) continue;
      const lowest = Math.min(...above.map((team) => team.caps[key] ?? Infinity));
      if (lowest <= cap) continue;
      found.push({ file, message: lowest === Infinity ? `The cap ${key} (${cap}) was removed.` : `The cap ${key} went up from ${cap} to ${lowest}.` });
    }
    return found;
  });
}

/** What a team file does, one line for each rule and cap. */
export function ruleLines({ rules, caps }: TeamFile, withNotes = false): string[] {
  const list = (texts: string[]) => texts.map((t) => shown(redactSecrets(t))).join(" or ");
  return [
    ...rules.map((rule) =>
      `  ${rule.action === "deny" ? "refuses" : "holds  "} ${rule.id}: tool ${list(rule.tool)}${rule.text.length > 0 ? `, text ${list(rule.text)}` : ""}` +
      (withNotes && rule.note ? `\n          its author wrote: ${shown(redactSecrets(rule.note), 200)}` : "")),
    ...Object.entries(caps).map(([key, cap]) => `  cap     ${key}: ${cap}`),
  ];
}

/** Without a shell, so that a name from a pull request can't become a command. */
function git(root: string, args: string[]): string {
  try {
    return execFileSync("git", ["-c", "core.fsmonitor=false", "-C", root, ...args], {
      encoding: "utf8", maxBuffer: 512 * 1024 * 1024, stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, GIT_TERMINAL_PROMPT: "0" },
    });
  } catch (err) {
    const { code, stderr } = err as NodeJS.ErrnoException & { stderr?: string };
    throw new Error(code === "ENOENT" ? "git isn't installed" : shown(stderr?.trim() || String(err), 200));
  }
}

/** What a commit holds. */
class Snapshot {
  private readonly commit: string;
  public readonly names: string[];

  constructor(private readonly root: string, ref: string) {
    if (ref === "" || ref.startsWith("-")) throw new Error("that isn't the name of a commit");
    this.commit = git(root, ["rev-parse", "--verify", "--quiet", "--end-of-options", `${ref}^{commit}`]).trim();
    this.names = git(root, ["ls-tree", "-r", "-z", "--name-only", "--full-tree", this.commit]).split("\0").filter(Boolean);
  }

  public text(name: string): string | undefined {
    return this.names.includes(name) ? git(this.root, ["cat-file", "blob", `${this.commit}:${name}`]) : undefined;
  }
}

/** The files git knows, or would add. Without git there are none. */
function filesIn(root: string): string[] {
  try {
    const listed = git(root, ["ls-files", "-z", "--cached", "--others", "--exclude-standard"]).split("\0").filter(Boolean);
    // One that was deleted is still known until the next commit.
    return listed.filter((name) => fs.lstatSync(path.join(root, name), { throwIfNoEntry: false }));
  } catch {
    return [];
  }
}

const isNamed = (name: string, file: string) => name === file || name.endsWith(`/${file}`);
const usable = (files: Map<string, Read>) => new Map([...files].flatMap(([name, read]): Array<[string, TeamFile]> => (read.team ? [[name, read.team]] : [])));

const counted = (n: number, one: string) => `${n} ${one}${n === 1 ? "" : "s"}`;

/** Something a person has to look at. `weaker` turns the check red, unless a maintainer lets it through. `broken` always does. */
interface Finding {
  level: "broken" | "weaker" | "note";
  file: string;
  /** What to mark in the file. */
  at?: string;
  message: string;
}

/** The first Haltwing that reads `.haltwing`. */
const FIRST_VERSION = "0.4.0";

type Locks = Map<string, SharedLock>;

/** Whether the project agreed on the tools of a server that is started in `dir`. */
const isPinned = (locks: Locks, dir: string, id: string, command: string[]) =>
  [...locks].some(([file, lock]) => {
    const from = projectOf(file);
    const pin = from === "." || dir === from || dir.startsWith(`${from}/`) ? lock.get(id) : undefined;
    return pin !== undefined && sameText(pin.command, command);
  });

/** The servers in one MCP config that Haltwing doesn't guard. The ones that were there before in the same way are only noted. */
function checkServers(file: string, text: string, before: string | undefined, locks: Locks, locksBefore: Locks, compare: boolean): Finding[] {
  const config = parseConfig(text);
  const old = before === undefined ? undefined : parseConfig(before);
  if ("error" in config) {
    return [{ level: compare && text !== before ? "weaker" : "note", file, message: `The servers in this file can't be checked. ${config.error}` }];
  }
  const dir = path.posix.dirname(file.endsWith(".cursor/mcp.json") ? path.posix.dirname(file) : file);
  const known = new Map(old && !("error" in old) ? old.servers : []);
  return config.servers.flatMap(([name, entry]): Finding[] => {
    const found: Finding[] = [];
    const was = known.get(name);
    const same = was !== undefined && stableJson(was) === stableJson(entry);
    const say = (message: string, isNew = !same) => void found.push({ level: compare && isNew ? "weaker" : "note", file, at: name, message: `The server ${shown(name)} ${message}` });
    const now = guarded(entry);
    const then = was && guarded(was);
    const key = keyInside(entry);
    if (key !== undefined) {
      found.push({ level: same ? "note" : "broken", file, at: name, message: `The server ${shown(name)} has a key or password in ${key}. Use a variable like \${API_KEY}, and replace the key, because git keeps the old one.` });
    }
    if (now === null) {
      const remote = !entry.command;
      const out = then && "id" in then;
      say(`${out ? "had Haltwing in front, and now it doesn't" : "has no Haltwing in front"}, so nothing checks its calls. ${remote ? "It is a remote server, and Haltwing can't go in front of those here." : "Run: npx haltwing team init"}`);
    } else if ("problem" in now) say(`doesn't count as behind Haltwing: ${now.problem}.`);
    else {
      const last = then && "id" in then ? then : undefined;
      if (isOlder(now.version, FIRST_VERSION)) say(`starts Haltwing ${now.version}, which doesn't read ${TEAM_DIR}. It takes ${FIRST_VERSION} or newer.`);
      else if (last && isOlder(now.version, last.version)) say(`goes back from Haltwing ${last.version} to ${now.version}.`);
      if (!isPinned(locks, dir, now.id, now.command)) {
        say(`has no agreed tools in ${TEAM_LOCK}, so it stays closed for everyone. Run: npx haltwing team pin`, !same || isPinned(locksBefore, dir, now.id, now.command));
      }
    }
    return found;
  });
}

/** What changed in a lock file, for the person who has to look at it. */
function checkLock(file: string, before: SharedLock | undefined, now: SharedLock | undefined): Finding[] {
  if ((before && writeLock(before)) === (now && writeLock(now))) return [];
  const found: Finding[] = [];
  const changes: string[] = [];
  const odd: string[] = [];
  for (const id of new Set([...(before?.keys() ?? []), ...(now?.keys() ?? [])])) {
    const [a, b] = [before?.get(id), now?.get(id)];
    if (a?.tools && b && !b.tools) {
      found.push({ level: "weaker", file, at: id, message: `The project gives up its agreement on the tools of ${shown(id)}. From then on only each person's own pins count.` });
      continue;
    }
    if (!a || !b) changes.push(`${shown(id)} is ${b ? "new" : "gone"}`);
    else {
      if (!sameText(a.command, b.command)) changes.push(`${shown(id)} has another command`);
      const names = [...new Set([...(a.tools?.keys() ?? []), ...(b.tools?.keys() ?? [])])].filter((tool) => {
        const [x, y] = [a.tools?.get(tool), b.tools?.get(tool)];
        return !x || !y || changeOf(x, y) !== null;
      });
      if (names.length > 0) changes.push(`${shown(id)} has other tools (${names.slice(0, 5).map((n) => shown(n, 60)).join(", ")}${names.length > 5 ? `, and ${names.length - 5} more` : ""})`);
    }
    for (const [tool, pin] of b?.tools ?? []) {
      if (a?.tools?.get(tool)?.description !== pin.description && scanSuspiciousDescription(pin.description).length > 0) odd.push(shown(tool, 60));
    }
  }
  found.push({
    level: "note", file,
    message: `A maintainer has to look at this file: it says which tools every teammate's agent may see. ${changes.length > 0 ? `${changes.slice(0, 8).join("; ")}.` : "It changed."}` +
      (odd.length > 0 ? ` LOOK CLOSELY at ${odd.slice(0, 5).join(", ")}: the text reads like orders to the agent, or names secret files.` : ""),
  });
  return found;
}

const OWNERS = [".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"];

/** Changes that decide whether this check still means something. */
function checkGuards(root: string, base: Snapshot, names: string[]): Finding[] {
  const now = new Set(names);
  const text = (name: string) => {
    const read = now.has(name) ? readOrdinary(path.join(root, name), LOCK_BYTES) : null;
    return read && ("problem" in read ? read.problem : read.text);
  };
  return [...new Set([...base.names, ...names])].sort().flatMap((file): Finding[] => {
    if (/(^|\/)node_modules\/(haltwing\/|\.bin\/haltwing)/.test(file)) {
      return now.has(file) && !base.names.includes(file) ? [{ level: "weaker", file, message: "This would be started instead of the real Haltwing. Don't keep node_modules in git." }] : [];
    }
    const [isWorkflow, isNpm] = [/^\.github\/workflows\/[^/]+\.ya?ml$/.test(file), path.posix.basename(file) === ".npmrc"];
    if (!isWorkflow && !isNpm && !OWNERS.includes(file)) return [];
    const [a, b] = [base.text(file) ?? null, text(file)];
    if (a === b || (isWorkflow && !/haltwing/i.test(`${a}${b}`))) return [];
    const why = isWorkflow ? "it decides what this check does" : isNpm ? "it decides where npx gets Haltwing and the servers from" : "it decides who has to review these files";
    return [{ level: "note", file, message: `A maintainer has to look at this file: ${why}. It ${a === null ? "is new" : b === null ? "was removed" : "changed"}.` }];
  }).filter((f, i, all) => f.level === "note" || all.findIndex((other) => other.level === f.level) === i);
}

/** On most Macs and on Windows these are the same file, and git keeps them apart. */
const looksLike = (name: string) => {
  const real = [".mcp.json", ".cursor/mcp.json"].find((file) => isNamed(name.toLowerCase(), file));
  return real !== undefined && !isNamed(name, real) ? real : undefined;
};

/**
 * Checks what a repository shares, and with `base` that nothing is weaker than it was there. Returns the exit code:
 * 1 if something is weaker, 2 if a file can't be used, holds a key, or can't be compared. `approvedBy` is the
 * maintainer who wants the weaker state. That lets through what gives a 1, and never a 2.
 */
export function checkTeam({ cwd, base, ifPresent, approvedBy }: { cwd: string; base?: string; ifPresent?: boolean; approvedBy?: string }): number {
  const folders = foldersUpToRoot(cwd);
  const root = folders.at(-1)!;
  if (isOwnFolder(root)) throw new Error(`This is your home folder, and ${TEAM_DIR} in it is your own. Run this in the project your team shares.`);
  const relative = (file: string) => path.relative(root, file).split(path.sep).join("/");
  let snapshot: Snapshot | undefined;
  let noBase: string | undefined;
  if (base !== undefined) {
    try {
      snapshot = new Snapshot(root, base);
    } catch (err) {
      noBase = err instanceof Error ? err.message : String(err);
    }
  }
  const names = filesIn(root);
  const old = snapshot?.names ?? [];
  const both = (file: string) => new Set([...folders.map((dir) => relative(path.join(dir, file))), ...names.filter((n) => isNamed(n, file)), ...old.filter((n) => isNamed(n, file))]);
  const before = new Map(old.filter((n) => isNamed(n, TEAM_FILE)).map((name): [string, Read] => [name, parseTeamFile(snapshot!.text(name)!)]));
  const now = new Map([...both(TEAM_FILE)].flatMap((name): Array<[string, Read]> => {
    const read = readTeamFile(path.join(root, name));
    return read ? [[name, read]] : [];
  }));
  if (now.size === 0 && before.size === 0) {
    if (noBase !== undefined) console.log(`No ${TEAM_FILE} here. Can't tell if there was one before: ${noBase}`);
    else if (!ifPresent) console.log(`No ${TEAM_FILE} in this project, so no team rules apply here. To make one: npx haltwing team init`);
    return 0;
  }

  const inCi = process.env.GITHUB_ACTIONS === "true";
  let code = 0;
  const report = ({ level, file, at, message }: Finding) => {
    const passes = level === "note" || (level === "weaker" && approvedBy !== undefined);
    if (!passes) code = Math.max(code, level === "broken" ? 2 : 1);
    const text = `${message}${level === "weaker" && passes ? ` Let through by ${shown(approvedBy!, 60)}.` : ""}`;
    console.error(`  ${passes ? "Look at" : "PROBLEM"} ${shown(file, 200).slice(1, -1)}: ${text}`);
    if (!inCi) return;
    let line = 1;
    try {
      const source = fs.readFileSync(path.join(root, file), "utf8");
      const found = at === undefined ? -1 : source.indexOf(JSON.stringify(at));
      if (found >= 0) line = source.slice(0, found).split("\n").length;
    } catch {
      // It was removed, so there is no line to mark.
    }
    console.log(annotation(passes ? "warning" : "error", file, line, "Haltwing for teams", text));
  };

  const broken: Finding[] = [];
  for (const [file, { team, problems }] of now) {
    console.log(`Team file ${shown(file, 200)}: ${team ? `OK, ${counted(team.rules.length, "rule")}` : "can't be used"}`);
    for (const line of team ? ruleLines(team) : []) console.log(line);
    broken.push(...problems.map((message): Finding => ({ level: "broken", file, message })));
  }
  const locks: Locks = new Map();
  const locksBefore: Locks = new Map();
  const changedLocks: Finding[] = [];
  for (const file of both(TEAM_LOCK)) {
    const last = old.includes(file) ? parseLock(snapshot!.text(file)!).lock : undefined;
    if (last) locksBefore.set(file, last);
    const read = readOrdinary(path.join(root, file), LOCK_BYTES);
    const { lock, problems } = !read ? { problems: [] } : "problem" in read ? { problems: [read.problem] } : parseLock(read.text);
    if (read) {
      const own = [...(lock?.values() ?? [])].filter((s) => s.tools === null).length;
      console.log(`Pinned tools ${shown(file, 200)}: ${lock ? `OK, ${counted(lock.size, "server")}${own > 0 ? `, ${own} of them per person` : ""}` : "can't be used"}`);
    }
    broken.push(...problems.map((message): Finding => ({ level: "broken", file, message })));
    if (lock) locks.set(file, lock);
    if (snapshot && problems.length === 0) changedLocks.push(...checkLock(file, last, lock));
  }
  if (broken.length > 0) console.error("Until this is fixed, Haltwing refuses every tool call in this project:");
  broken.forEach(report);
  for (const file of [...now.keys(), ...locks.keys()]) {
    const text = fs.readFileSync(path.join(root, file), "utf8");
    if (redactSecrets(text) !== text) report({ level: "broken", file, message: "There is a key or password in this file. Take it out, and replace the key, because git keeps the old one." });
  }

  const servers: Finding[] = names.flatMap((file): Finding[] => {
    const twin = looksLike(file);
    if (twin) return [{ level: snapshot && !old.includes(file) ? "weaker" : "note", file, message: `On a Mac or on Windows this is read as ${twin}. Use that name, so that it can be checked.` }];
    if (path.posix.basename(file).toLowerCase() === ".cursor") return [{ level: snapshot && !old.includes(file) ? "weaker" : "note", file, message: "It must be an ordinary folder, not a file or a link." }];
    if (!isNamed(file, ".mcp.json") && !isNamed(file, ".cursor/mcp.json")) return [];
    const read = readConfig(path.join(root, file));
    if (!read) return [];
    if ("problem" in read) return [{ level: snapshot ? "weaker" : "note", file, message: read.problem }];
    return checkServers(file, read.text, snapshot?.text(file), locks, locksBefore, snapshot !== undefined);
  });

  if (noBase !== undefined) {
    servers.forEach(report);
    console.error(`\nCan't compare with the commit given as --base: ${noBase}`);
    console.error("On GitHub, give actions/checkout fetch-depth: 0.");
    return 2;
  }
  const found = [...servers, ...changedLocks];
  if (snapshot) {
    found.push(...[...before].filter(([, read]) => !read.team).map(([file]): Finding => ({ level: "note", file, message: "It could not be used before this change, so nothing was compared with it. Read it yourself." })));
    // A file that can't be used now was reported already. It refuses everything, so it isn't weaker.
    const unusable = [...now].filter(([, read]) => !read.team).map(([file]) => file);
    found.push(...weakenings(usable(before), usable(now)).filter((w) => !unusable.includes(w.file)).map(({ file, rule, message }): Finding => ({ level: "weaker", file, at: rule, message })));
    found.push(...checkGuards(root, snapshot, names));
  }
  // The ones that turn it red come first, because GitHub shows only the first few.
  const rank = { broken: 0, weaker: 1, note: 2 };
  found.sort((a, b) => rank[a.level] - rank[b.level]);
  if (found.length > 0) console.error("");
  found.forEach(report);
  if (code === 1) {
    console.error(`\nThis is weaker than before. If the team wants it: a maintainer adds the label ${APPROVE_LABEL} to the pull request. That counts for this state only, so after another push it has to be added again.`);
  } else if (code === 0) {
    console.log(!snapshot ? "\nHaltwing reads this when an AI app starts it in this project, so restart the app after a change."
      : found.some((f) => f.level === "weaker") ? `\nWeaker than before, and let through by ${shown(approvedBy!, 60)}.` : "\nNothing is weaker than before.");
  }
  return code;
}
