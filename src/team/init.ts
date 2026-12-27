import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { applyPlan } from "../setup.js";
import { haltwingHome } from "../shields/operator.js";
import { hideSecrets } from "../shields/policy.js";
import { redactSecrets } from "../shields/scan-output.js";
import { scanSuspiciousDescription } from "../shields/schema-pin.js";
import type { McpToolDefinition } from "../types.js";
import { stringsIn } from "../util/json.js";
import { ask, isInteractive } from "../util/prompt.js";
import { foldersUpToRoot, isOwnFolder, readOrdinary, readTeamFile, shown, TEAM_DIR, TEAM_FILE, TEAM_LOCK } from "./file.js";
import { changeOf, LOCK_BYTES, parseLock, sameText, sharedToolOf, writeLock, type SharedLock, type SharedServer } from "./pins.js";
import { launch, movesOn, planProject, type ProjectEntry, type ProjectPlan } from "./project.js";
import { askForTools } from "./tools.js";

const STARTER = {
  version: 1,
  rules: [
    {
      id: "hold-data-loss",
      action: "require_approval",
      tool: "*",
      text: ["drop table", "drop database", "drop schema", "truncate table"],
      note: "Deleting whole tables needs a person.",
    },
    {
      id: "hold-merge-and-deploy",
      action: "require_approval",
      tool: ["merge_pull_request", "deploy_"],
      note: "Merging and deploying needs a person.",
    },
    {
      id: "hold-force-push",
      action: "require_approval",
      tool: "*",
      text: ["git push*--force", "git push* -f"],
      note: "A force push can delete the work of others.",
    },
  ],
};

const counted = (n: number, one: string) => `${n} ${one}${n === 1 ? "" : "s"}`;

/** A command to print: in one line, without keys. */
export const showCommand = (command: string[]) => shown(hideSecrets(redactSecrets(command.join(" "))), 200).slice(1, -1);

async function agree(question: string, yes: boolean): Promise<boolean> {
  if (yes) return true;
  if (!isInteractive()) throw new Error("Nothing was changed. Add --yes to go ahead without being asked.");
  return /^(y|yes)?$/i.test((await ask(`\n${question} [Y/n] `)).trim());
}

/** The root of the repository that a command is typed in. */
function rootOf(cwd: string): string {
  const root = fs.realpathSync(foldersUpToRoot(cwd).at(-1)!);
  if (isOwnFolder(root)) throw new Error(`This is your home folder, and ${TEAM_DIR} in it is your own. Go to the project your team shares, and run this there.`);
  return root;
}

const WORKFLOW = ".github/workflows/haltwing.yml";
const OWNERS = ".github/CODEOWNERS";

const workflow = (version: string) => `name: Haltwing
on:
  pull_request:
    types: [opened, synchronize, reopened, labeled, unlabeled]
permissions:
  contents: read
jobs:
  haltwing:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: Haltwing/haltwing@v${version}
`;

const owners = (owner: string) =>
  `# Whoever changes what protects this project needs a review from here.\n${[`${TEAM_DIR}/`, ".mcp.json", "**/.cursor/mcp.json", ".npmrc", "/.github/workflows/", "/.github/CODEOWNERS"].map((p) => `${p} ${owner}`).join("\n")}\n`;

const indented = (text: string) => text.trimEnd().split("\n").map((line) => `   ${line}`).join("\n");

/** Creates a file and its folders. Never replaces one, and never follows a link out of the repository. */
function createFile(root: string, file: string, text: string): void {
  let dir = root;
  for (const part of file.split("/").slice(0, -1)) {
    dir = path.join(dir, part);
    fs.mkdirSync(dir, { recursive: true });
    if (!fs.lstatSync(dir).isDirectory()) throw new Error(`${shown(path.relative(root, dir))} must be an ordinary folder, not a link. ${file} was not created.`);
  }
  fs.writeFileSync(path.join(root, file), text, { flag: "wx" });
}

/** Offers the check for pull requests and the reviewers. Returns what is left to do by hand. */
async function offerGithub(root: string, version: string, { github, owner, yes }: { github: boolean; owner?: string; yes: boolean }): Promise<{ workflow: boolean; owners: boolean }> {
  const exists = (file: string) => fs.lstatSync(path.join(root, file), { throwIfNoEntry: false }) !== undefined;
  const left = { workflow: !exists(WORKFLOW), owners: true };
  const asks = isInteractive() && !yes;
  if (left.workflow && (github || (asks && /^(y|yes)?$/i.test((await ask(`\nUse GitHub? Create ${WORKFLOW}, which checks every pull request? [Y/n] `)).trim())))) {
    createFile(root, WORKFLOW, workflow(version));
    console.log(`Created ${WORKFLOW}`);
    left.workflow = false;
    github = true;
  }
  if ([OWNERS, "CODEOWNERS", "docs/CODEOWNERS"].some(exists)) return left;
  let who = owner;
  if (who === undefined && asks && github) {
    who = (await ask(`\nWho has to review changes to these files? A GitHub name like @name or @org/team, or nothing to skip: `)).trim() || undefined;
    if (who !== undefined && !OWNER.test(who)) {
      console.error(`${shown(who)} isn't a GitHub name like @name or @org/team, so no ${OWNERS} was created.`);
      who = undefined;
    }
  }
  if (who !== undefined) {
    createFile(root, OWNERS, owners(who));
    console.log(`Created ${OWNERS}`);
    left.owners = false;
  }
  return left;
}

const OWNER = /^@[A-Za-z0-9-]+(\/[\w.-]+)?$/;

const label: Record<ProjectEntry["state"], string> = {
  protect: "protect      ",
  update: "update       ",
  ready: "protected    ",
  unprotect: "restore      ",
  remote: "NOT covered  ",
  odd: "NOT covered  ",
};

export function describeProject(plans: ProjectPlan[]): void {
  for (const { relative, target, servers, error } of plans) {
    console.log(`\n${relative}  (${target.client})`);
    if (error) console.log(`  NOT CHANGED: ${error}`);
    else if (servers.length === 0) console.log("  no servers to change");
    for (const s of servers) {
      const why = s.state === "remote" ? "a remote server. Haltwing can't go in front of it here" : (s.problem ?? "");
      console.log(`  ${label[s.state]}${shown(s.name).slice(1, -1)}${s.command ? `: ${showCommand(s.command)}` : ""}${why ? `\n               ${why}` : ""}`);
    }
  }
}

export async function initTeam({ cwd, version, yes = false, dryRun = false, undo = false, github = false, owner }: {
  cwd: string; version: string; yes?: boolean; dryRun?: boolean; undo?: boolean; github?: boolean; owner?: string;
}): Promise<number> {
  if (owner !== undefined && !OWNER.test(owner)) throw new Error("--owner takes a GitHub name like @name or @org/team. Nothing was changed.");
  if (undo && (github || owner !== undefined)) throw new Error("--undo takes no --github and no --owner. Nothing was changed.");
  const root = rootOf(cwd);
  const plans = planProject(root, version, { undo, home: haltwingHome() });
  const changes = plans.filter((p) => !p.error && p.after !== p.before);
  const failed = plans.filter((p) => p.error);
  // Whatever has that name stays, also a link that leads nowhere.
  const exists = (file: string) => fs.lstatSync(path.join(root, file), { throwIfNoEntry: false }) !== undefined;
  const create = undo ? [] : [TEAM_FILE, TEAM_LOCK].filter((file) => !exists(file));
  if (exists(TEAM_DIR) && !fs.lstatSync(path.join(root, TEAM_DIR)).isDirectory()) throw new Error(`${TEAM_DIR} must be an ordinary folder, not a file or a link. Nothing was changed.`);

  console.log(`Project: ${shown(root, 300).slice(1, -1)}`);
  if (create.includes(TEAM_FILE)) console.log(`\n${TEAM_FILE}  new. It holds a few risky calls until a person approves.`);
  if (create.includes(TEAM_LOCK)) console.log(`${TEAM_LOCK}  new. It will hold the tools your team agrees on.`);
  if (github && !exists(WORKFLOW)) console.log(`${WORKFLOW}  new. It checks every pull request.`);
  if (owner !== undefined && ![OWNERS, "CODEOWNERS", "docs/CODEOWNERS"].some(exists)) console.log(`${OWNERS}  new. ${owner} has to review changes to these files.`);
  describeProject(plans);
  if (!undo && changes.length > 0) {
    console.log(`\nEach server gets this in front of its command, the same for every teammate:\n  npx ${launch(version, "<name>", "<app>", []).args.join(" ")}`);
  }
  const count = changes.reduce((n, p) => n + p.servers.filter((s) => ["protect", "update", "unprotect"].includes(s.state)).length, 0);
  if (dryRun) {
    console.log("\nDry run: nothing was changed.");
    return failed.length > 0 ? 1 : 0;
  }
  if (create.length + changes.length === 0) console.log("\nNothing needed changing.");
  else {
    const what = [create.length > 0 && `create ${counted(create.length, "file")}`, count > 0 && `${undo ? "restore" : "change"} ${counted(count, "server")}`].filter(Boolean).join(" and ");
    if (!(await agree(`${what[0].toUpperCase()}${what.slice(1)}?`, yes))) {
      console.log("Nothing was changed.");
      return 0;
    }
    if (create.length > 0) fs.mkdirSync(path.join(root, TEAM_DIR), { recursive: true });
    for (const file of create) {
      fs.writeFileSync(path.join(root, file), file === TEAM_FILE ? `${JSON.stringify(STARTER, null, 2)}\n` : writeLock(new Map()), { flag: "wx" });
    }
    for (const plan of changes) console.log(`\nUpdated ${plan.relative}\n  copy of the old one: ${applyPlan({ ...plan, servers: [], pins: [] })}`);
  }
  for (const { relative, error } of failed) console.error(`\nNOT changed: ${relative}\n  ${error}`);
  if (undo) {
    console.log(`\n${TEAM_DIR} is still there, and its rules still count. To remove it as well: git rm -r ${TEAM_DIR}`);
    return failed.length > 0 ? 1 : 0;
  }

  let code = failed.length > 0 ? 1 : 0;
  const left = toPin(root, version);
  if (left.length > 0) {
    // Starting servers is another question than changing files, so a --yes for one isn't one for the other.
    if (isInteractive() && !yes) {
      code = await pinTeam({ cwd: root, version }).then((c) => Math.max(c, code), (err: Error) => (console.error(err.message), 1));
    }
    else console.log(`\nStill closed until their tools are agreed on: ${left.map((s) => shown(s.id).slice(1, -1)).join(", ")}. Run: npx haltwing team pin`);
  }
  if (create.length + changes.length > 0 || github || owner !== undefined) {
    const by = await offerGithub(root, version, { github, owner, yes }).catch((err: Error) => (console.error(`\n${err.message}`), (code = 1), { workflow: true, owners: true }));
    printNextSteps(root, version, plans, by);
  }
  return code;
}

function printNextSteps(root: string, version: string, plans: ProjectPlan[], left: { workflow: boolean; owners: boolean }): void {
  const files = [TEAM_DIR, ...plans.filter((p) => !p.error).map((p) => p.relative), ...(left.workflow ? [] : [WORKFLOW]), ...(left.owners ? [] : [OWNERS])];
  let ignored = "";
  try {
    ignored = execFileSync("git", ["-C", root, "check-ignore", "--", TEAM_FILE, TEAM_LOCK, ...files.slice(1)], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
  } catch {
    // None is ignored, or this isn't a git repository.
  }
  const steps = [
    `Look at ${TEAM_FILE} and change it to fit your team, for example with the name of your live database. Then commit:
${ignored ? `\n   Your .gitignore leaves these out, so git needs -f to add them: ${shown(ignored, 300)}\n` : ""}
   git add ${files.join(" ")}
   git commit -m "Add Haltwing for the team"`,
    `Each teammate runs this once, from the folder above their copy:

   npx haltwing@latest setup <folder of the project>`,
    ...(left.workflow ? [`To check every pull request on GitHub, save this as ${WORKFLOW}, or run: npx haltwing team init --github\n\n${indented(workflow(version))}`] : []),
    ...(left.owners ? [`So that nobody weakens it unseen, add this at the end of your CODEOWNERS, with your own name or team. If there is none yet: npx haltwing team init --owner @your-org/your-team\n\n${indented(owners("@your-org/your-team"))}`] : []),
    `In the branch protection of your main branch on GitHub, turn on:

   - Require a pull request before merging, and with it: Require review from Code Owners, and Dismiss stale approvals
   - Require status checks to pass, and choose: haltwing
   - Do not allow bypassing the above settings

   A pull request can also change the workflow that checks it. So without the review from code owners and the required
   check, all of this only informs. For private repositories GitHub offers it from the Pro and Team plans on.`,
  ];
  console.log(`${fs.existsSync(path.join(root, ".git")) ? "" : `\nThis isn't a git repository. ${TEAM_DIR} belongs in the top folder of the one your team shares.\n`}
Next:

${steps.map((step, i) => `${i + 1}. ${step}`).join("\n\n")}`);
}

interface ToPin {
  id: string;
  command: string[];
  env?: Record<string, string>;
}

/** The servers of the project that are behind Haltwing, each once. */
function projectServers(root: string, version: string): ToPin[] {
  const found = new Map<string, ToPin>();
  for (const { servers } of planProject(root, version)) {
    for (const { state, id, command, env } of servers) {
      if ((state === "ready" || state === "update") && id && command && !found.has(id)) found.set(id, { id, command, env });
    }
  }
  return [...found.values()];
}

function readLock(root: string): SharedLock {
  const read = readOrdinary(path.join(root, TEAM_LOCK), LOCK_BYTES);
  if (!read) return new Map();
  const { lock, problems } = "problem" in read ? { problems: [read.problem] } : parseLock(read.text);
  if (!lock) throw new Error(`${TEAM_LOCK} can't be used. ${problems.join(" ")} Nothing was changed.`);
  return lock;
}

const settled = (lock: SharedLock, { id, command }: ToPin) => {
  const pin = lock.get(id);
  return pin !== undefined && sameText(pin.command, command);
};

const toPin = (root: string, version: string) => {
  const lock = readLock(root);
  return projectServers(root, version).filter((s) => !settled(lock, s));
};

/** What makes these tools different on another computer. */
function ownTraces(tools: McpToolDefinition[], root: string): string | undefined {
  const traces = [root, os.homedir(), os.hostname()].filter((t) => t.length > 3);
  for (const tool of tools) {
    const text = stringsIn(tool).join("\n");
    if (traces.some((t) => text.includes(t))) return tool.name;
  }
  return undefined;
}

/** Lets a project agree on the tools of its servers. To learn them it has to start the servers, so it asks first. */
export async function pinTeam({ cwd, version, names = [], perPerson = false, yes = false, timeoutMs }: {
  cwd: string; version: string; names?: string[]; perPerson?: boolean; yes?: boolean; timeoutMs?: number;
}): Promise<number> {
  const root = rootOf(cwd);
  const own = readTeamFile(path.join(root, TEAM_FILE));
  if (!own) throw new Error(`There is no ${TEAM_FILE} in this project yet. Run: npx haltwing team init`);
  const lock = readLock(root);
  const servers = projectServers(root, version);
  const unknown = names.find((n) => !servers.some((s) => s.id === n));
  if (unknown !== undefined) {
    throw new Error(`No server of this project runs through Haltwing as ${shown(unknown)}. ${servers.length > 0 ? `There are: ${servers.map((s) => s.id).join(", ")}` : "Run: npx haltwing team init"}`);
  }
  if (perPerson && names.length === 0) throw new Error("Name the servers whose tools depend on who uses them: npx haltwing team pin --per-person <name>");
  const chosen = names.length > 0 ? servers.filter((s) => names.includes(s.id)) : servers.filter((s) => !settled(lock, s));
  const stale = [...lock.keys()].filter((id) => !servers.some((s) => s.id === id));
  const next: SharedLock = new Map([...lock].filter(([id]) => !stale.includes(id)));
  const save = () => {
    const file = path.join(root, TEAM_LOCK);
    const text = writeLock(next);
    if (readOrdinary(file, LOCK_BYTES) && writeLock(lock) === text) return console.log(`\n${TEAM_LOCK} stays as it is.`);
    const tmp = `${file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, text);
    fs.renameSync(tmp, file);
    console.log(`\nSaved ${TEAM_LOCK}. Read the change, then commit it. Teammates get it with their next pull, and restart their app.`);
  };
  for (const id of stale) console.log(`${shown(id).slice(1, -1)} isn't in the project's MCP configs any more, so its pins go.`);

  const withKey = chosen.filter(({ command }) => redactSecrets(command.join(" ")) !== command.join(" "));
  const KEY = "there is a key in its command. Move it to a variable like ${API_KEY}, and replace the key, because git keeps the old one";
  if (perPerson) {
    if (withKey.length > 0) throw new Error(`${withKey.map((s) => s.id).join(", ")}: ${KEY}. Nothing was changed.`);
    console.log("For these, the project doesn't agree on tools. Each person's own pins count, and the project's rules:");
    for (const { id, command } of chosen) {
      console.log(`  ${id}${lock.get(id)?.tools ? "  (gives up the tools that were agreed on)" : ""}`);
      next.set(id, { command, tools: null });
    }
    if (!(await agree(`Save this for ${counted(chosen.length, "server")}?`, yes))) return (console.log("Nothing was changed."), 0);
    save();
    return 0;
  }
  const refused = new Map<string, string>();
  const start = chosen.filter((server) => {
    const { id, command } = server;
    const why = withKey.includes(server) ? KEY : movesOn(command, os.homedir());
    if (why) refused.set(id, why);
    return !why;
  });
  if (chosen.length === 0 && stale.length === 0) {
    console.log(servers.length > 0 ? "Every server of this project is pinned already. To pin one again: npx haltwing team pin <name>" : "No server of this project runs through Haltwing, so there is nothing to pin.");
    return 0;
  }
  if (start.length > 0) {
    console.log(`\nTo see their tools, this STARTS ${start.length === 1 ? "this server" : `these ${start.length} servers`} on your computer, as your AI app would, and stops ${start.length === 1 ? "it" : "them"} again. It calls no tool:\n`);
    for (const { id, command } of start) console.log(`  ${id}: ${showCommand(command)}`);
    if (!(await agree(`Start ${start.length === 1 ? "it" : "them"}?`, yes))) return (console.log("Nothing was started or changed."), 0);
  }

  let differs = false;
  const results = await Promise.all(start.map(async (server) => ({ server, result: await askForTools(server.command, { root, env: server.env, timeoutMs }).catch((err: Error) => err) })));
  for (const { server: { id, command }, result } of results) {
    if (result instanceof Error) {
      refused.set(id, result.message);
      continue;
    }
    const trace = ownTraces(result, root);
    if (trace !== undefined) {
      refused.set(id, `the tool ${shown(trace)} names a folder or the name of this computer, so it is different for each teammate. Use: npx haltwing team pin --per-person ${id}`);
      continue;
    }
    if (new Set(result.map((t) => t.name)).size < result.length) {
      refused.set(id, "it lists a tool twice");
      continue;
    }
    const pin: SharedServer = { command, pinnedOn: process.platform, tools: new Map(result.map((t) => [t.name, sharedToolOf(t)])) };
    const before = lock.get(id)?.tools;
    console.log(`\n${id}: ${counted(result.length, "tool")}${before ? "" : `: ${result.map((t) => shown(t.name, 60).slice(1, -1)).join(", ") || "none"}`}`);
    const changes = !before ? [] : [
      ...result.flatMap((tool) => {
        const old = before.get(tool.name);
        const change = old ? changeOf(old, pin.tools!.get(tool.name)!) : "it is new";
        if (!change) return [];
        const texts = old?.description === pin.tools!.get(tool.name)!.description ? "" : `${old ? `\n      before: ${shown(old.description, 400)}` : ""}\n      now:    ${shown(pin.tools!.get(tool.name)!.description, 400)}`;
        return [`${shown(tool.name, 60)}: ${change}${texts}`];
      }),
      ...[...before.keys()].filter((name) => !pin.tools!.has(name)).map((name) => `${shown(name, 60)}: it is gone`),
    ];
    if (before && changes.length === 0) console.log("  the same tools as before");
    for (const change of changes) console.log(`  CHANGED  ${change}`);
    const odd = result.filter((tool) => scanSuspiciousDescription(stringsIn(tool).join("\n")).length > 0);
    for (const tool of odd) console.log(`  LOOK AT  ${shown(tool.name, 60)}: its text looks like orders to the agent, or names secret files`);
    if (odd.length > 0 && yes) {
      refused.set(id, "a tool looks suspicious, so a person has to say yes. Run this in a terminal, without --yes");
      continue;
    }
    differs ||= changes.length > 0 || odd.length > 0;
    next.set(id, pin);
  }
  if (differs && !(await agree("Is this what your team wants its agents to see? Save it?", yes))) return (console.log("Nothing was saved."), 1);
  save();
  if (refused.size > 0) {
    console.error(`\nNOT pinned, so ${refused.size === 1 ? "it stays" : "they stay"} closed for everyone:`);
    for (const [id, why] of refused) console.error(`  ${id}: ${why}`);
    return 1;
  }
  return 0;
}
