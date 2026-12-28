#!/usr/bin/env node
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { AuditLogger, verifyAuditLog } from "./audit/logger.js";
import { DEFAULT_CONFIG, loadConfig } from "./config.js";
import { startLlmHttpProxy } from "./proxy/llm-http.js";
import { startMcpHttpProxy } from "./proxy/mcp-http.js";
import { McpStdioProxy } from "./proxy/mcp-stdio.js";
import { clearKillFile, killFilesNamedIn, readKillFile, usedUpCap } from "./shields/circuit-breaker.js";
import { killEverywhere } from "./shields/kill.js";
import { BY_PERSON, resetByPerson } from "./shields/person.js";
import { createOperatorRecord, haltwingHome, OperatorGate, resetMessage, saveOperatorRecord, unlockOperator, type Clearance } from "./shields/operator.js";
import { proxiesWithOtherPasscode, registeredProxies, registerRunning, stillOtherPasscode, setupKillFile, userKillFile } from "./shields/running.js";
import { atLeast, githubAnnotation, redactReport, SEVERITIES } from "./shields/scan-output.js";
import { discoverLocalMcpConfigs, discoverRepoMcpConfigs, scanMcpConfigFile, type FindingSeverity, type ScanReport } from "./shields/scanner.js";
import { SchemaPinShield } from "./shields/schema-pin.js";
import { TouchId } from "./shields/touch-id.js";
import { hasTouchId, makeTouchIdApp, removeTouchIdApp, touchIdAppState } from "./shields/touch-id-app.js";
import { install, installedAt, packageVersion, isLocalAddress, planSetup, readPinHistory, remoteHelp, loadOwnConfig, serversToChange, setupTargets, startProblem, updateFile, writeOwnConfig, type FilePlan, type PlannedServer } from "./setup.js";
import { checkTeam } from "./team/check.js";
import { initTeam, pinTeam } from "./team/init.js";
import { describeClone } from "./team/clone.js";
import { projectFolders, shown, TEAM_FILE } from "./team/file.js";
import { loadTeam, type Started, type Team } from "./team/rules.js";
import { ask, isInteractive } from "./util/prompt.js";
import type { HaltwingConfig } from "./types.js";

function printHelp(): void {
  console.log(`
HALTWING — Zero-dependency MCP & AI-Agent Kill-Switch Firewall

Usage:
  haltwing --version

  haltwing init
      Write a default haltwing.config.json into the current directory.

  haltwing setup [folder of a project] [--dry-run] [--yes] [--undo]
      Protect every local MCP server in Claude Desktop, Claude Code, Cursor and Codex.
      After an upgrade, run it again to move them to the new version.
      Shows the changes and asks first, and keeps a copy of each file it edits.
      If the project shares Haltwing rules (.haltwing), it says what they add. It starts nothing of the project.
      On a Mac with Touch ID it also offers to let you approve calls with your finger. --undo takes that out too.

  haltwing passcode
      Set the operator passcode that approving a call and resetting the kill switch need. With Touch ID on you
      don't need one, except to approve with the lid closed.

  haltwing wrap [--name <serverId>] [--agent <id>] [--config <path>] [--no-ui] -- <cmd> [args...]
      Wrap any stdio MCP server with anti-rug-pull pinning, spend/loop circuit breaker,
      and 1-tap Airlock approvals (http://127.0.0.1:8788 + Telegram/Slack).

  haltwing mcp-http --upstream <url> [--name <serverId>] [--port 8789] [--config <path>] [--no-ui]
      Proxy any remote Streamable HTTP MCP server (n8n, Stripe, Supabase, etc.)
      with all 3 Haltwing shields enabled.

  haltwing llm-proxy --upstream <url> [--port 8787] [--config <path>] [--no-ui]
      Run a drop-in OpenAI/Anthropic HTTP proxy enforcing dollar caps & 429 loop cutoffs.

  haltwing scan [path...] [--repo] [--json] [--fail-on low|medium|high|critical]
      Audit local Claude Desktop / Cursor / project mcp.json files for leaked secrets,
      unpinned npx rug-pull vectors, and unprotected high-privilege MCP servers.
      --repo checks every MCP config under the current folder instead. With --fail-on the exit
      code is 1 if anything is at least that serious. An unreadable file always exits 2.

  haltwing team init [--dry-run] [--yes] [--undo] [--github] [--owner <@name or @org/team>]
      For a repository that a team shares: write .haltwing with rules to start from, and put Haltwing in front of
      the servers in its .mcp.json and .cursor/mcp.json. Shows the changes and asks first.
      --github also adds a check for pull requests, and --owner says who has to review changes to all of this.
      Neither ever changes a workflow or CODEOWNERS that is there already.

  haltwing team pin [<server>...] [--yes] [--per-person]
      Write the tools of the repository's servers to .haltwing/lock.json, so that every teammate gets those and no
      others. Has to start the servers once, and asks before it does. --per-person is for servers whose tools
      depend on who uses them.

  haltwing team check [--base <git ref>]
      Say if the team files in this repository can be used, and what they do. With --base the exit code is 1
      if something is weaker than in that commit: a rule or cap, or a server without Haltwing or without agreed
      tools. A file that can't be used, or a new key in one, exits 2.

  haltwing kill [reason]
      Stop every running proxy of yours, whichever folder you are in, and any that starts later.
      Exits with 1 and names them if there are proxies it can't be sure about.

  haltwing reset
      Lift the kill switch, wherever it was engaged. Says why it was on and asks for your finger or your passcode.

  haltwing unpin [serverId]
      Clear pinned MCP tool hashes from haltwing.lock.json. Restart the AI app afterwards.

  haltwing verify-audit [path]
      Cryptographically verify the SHA-256 hash chain of haltwing.audit.jsonl.
`);
}

function getFlag(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx === -1) return undefined;
  if (idx + 1 >= args.length) throw new Error(`${flag} needs a value`);
  return args[idx + 1];
}

/**
 * After `haltwing setup` the proxies share one config in the home folder. Typing `haltwing kill`
 * anywhere has to reach them, and the caps set there have to count for `llm-proxy`, unless the current folder has a config of its own.
 */
function sharedConfig(cmd: string): string | undefined {
  if (!["kill", "reset", "unpin", "verify-audit", "passcode", "llm-proxy"].includes(cmd)) return undefined;
  if (fs.existsSync(path.resolve(process.cwd(), "haltwing.config.json"))) return undefined;
  const shared = path.join(haltwingHome(), "haltwing.config.json");
  return fs.existsSync(shared) ? shared : undefined;
}

/** Creates or changes the passcode. Needs a real terminal, so an agent can't set one by accident. */
async function setPasscode({ operatorFile, touchId }: HaltwingConfig): Promise<void> {
  if (!isInteractive()) throw new Error("Run `npx haltwing passcode` yourself, in a terminal. Your agent should not know the passcode.");
  const current = new OperatorGate(operatorFile).record();
  if (current && !unlockOperator(current, await ask("Current passcode: ", { hidden: true }))) throw new Error("That isn't the current passcode.");
  const passcode = await ask("New passcode, at least 12 characters: ", { hidden: true });
  const record = createOperatorRecord(passcode);
  if ((await ask("Again: ", { hidden: true })) !== passcode) throw new Error("Those didn't match. Nothing was changed.");
  // An agent can open a terminal of its own too. Where a finger is enough to approve, it could make a passcode here and approve with that.
  const finger = new TouchId(touchId);
  if (!current && finger.on) {
    console.log("A popup asks if this is you.");
    await finger.person("set a first passcode.\n\nWhoever knows it can approve calls. Only go on if you are choosing one right now", "Cancel").catch((err: Error) => {
      throw new Error(`${err.message} No passcode was set.`);
    });
  }
  saveOperatorRecord(operatorFile, record);
  console.log(`Passcode set. Only a public key was stored, in ${operatorFile}`);
  if (current) console.log("Restart your AI apps: proxies that are already running still expect the old one.");
  else if (finger.on) console.log("Restart your AI apps: proxies that are already running don't take a passcode that wasn't there when they started.");
}

/** Whether a proxy with these settings lifts the kill switch for a finger. */
const takesFinger = (config: HaltwingConfig) => config.touchId && touchIdAppState() !== "none";

const counted = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/** Stops every proxy of this user, and says which ones it can't be sure about. */
function killEverything(configPath: string | undefined, reason: string): void {
  const own: string[] = [];
  try {
    // An emergency stop only needs to know where the kill switch is, so other mistakes don't matter.
    own.push(loadConfig(configPath, { validate: false }).killSwitchFile);
  } catch (err) {
    console.error(`Warning: ${err instanceof Error ? err.message : String(err)}`);
  }
  const { stopped, unsure, failed, sawProcesses } = killEverywhere(reason, own);
  if (failed.length > 0) throw new Error(`The kill switch could not be saved, so proxies that watch these files were NOT stopped:\n  ${failed.join("\n  ")}`);

  console.log(`KILL SWITCH ENGAGED: ${userKillFile()} (${reason})`);
  console.log(
    stopped.length > 0
      ? `Stopped ${counted(stopped.length, "running proxy", "running proxies")}: ${stopped.map((r) => r.serverId).join(", ")}`
      : "No proxy of this version is running. Any that starts now is stopped too.",
  );
  if (!sawProcesses) console.error("The list of processes can't be read. Proxies older than 0.2.1 that were started in other folders may still run.");
  if (unsure.length > 0) {
    console.error(`\nNOT stopped, as far as Haltwing can tell:`);
    for (const { pid, command } of unsure) console.error(`  process ${pid}: ${command.slice(0, 200)}`);
    console.error("They run an older version, or use another HALTWING_HOME. Quit the app that started them, or run this again in the folder they were started from.");
  }
  if (!sawProcesses || unsure.length > 0) process.exitCode = 1;
  console.log("To let agents run again: haltwing reset");
}

/** Lifts every kill that this passcode can lift, wherever `haltwing kill` or a proxy wrote it. */
async function resetEverything(config: HaltwingConfig): Promise<void> {
  const own = path.resolve(config.killSwitchFile);
  const everyone = userKillFile();
  const running = registeredProxies();
  const elsewhere = running.map((r) => r.killSwitchFile).filter((file) => readKillFile(file)?.killedAt !== undefined);
  // The ones that name others go last, so that a reset that fails halfway can be repeated.
  const files = [...new Set([...killFilesNamedIn(own), ...killFilesNamedIn(everyone), ...elsewhere, setupKillFile(), own, everyone])]
    .sort((a, b) => Number(a === everyone) - Number(b === everyone))
    .filter((file) => fs.existsSync(file));
  if (files.length === 0) {
    console.log(`The kill switch is not on (${own})`);
    return;
  }
  const operator = new OperatorGate(config.operatorFile);
  const record = operator.record();
  const touchId = new TouchId(config.touchId);
  let passcode = "";
  if (touchId.on && record && isInteractive()) passcode = await ask("Passcode, or Enter to use Touch ID: ", { hidden: true });
  const byFinger = touchId.on && passcode === "";
  const others = byFinger ? [] : running.filter((r) => r.operatorFile !== path.resolve(config.operatorFile));
  const skipped = files.filter((file) => file !== own && file !== everyone && others.some((r) => r.killSwitchFile === file));
  const staying = others.filter((r) => files.includes(everyone) || skipped.includes(r.killSwitchFile));
  const clearing = files.filter((file) => !skipped.includes(file));
  for (const file of clearing) console.log(`On: ${readKillFile(file)?.reason ?? "no reason given"}  (${file})`);
  if (staying.length > 0) {
    console.log(`Stays stopped, because it uses another passcode: ${staying.map((r) => `${r.serverId} (${r.killSwitchFile})`).join(", ")}`);
  }
  if (clearing.length === 0) {
    process.exitCode = 1;
    return;
  }

  let clearance: Clearance;
  if (byFinger) {
    console.log("A popup asks for your finger, or for the password of this Mac.");
    clearance = await resetByPerson(touchId);
  } else {
    if (!record) throw new Error("Set an operator passcode first. Run: haltwing passcode");
    const oldPasscode = proxiesWithOtherPasscode(operator);
    if (oldPasscode.length > 0) throw new Error(stillOtherPasscode(oldPasscode));
    const sign = unlockOperator(record, passcode || (await ask("Passcode: ", { hidden: true })));
    if (!sign) throw new Error("Wrong passcode. The kill switch is still on.");
    const clearedAt = new Date().toISOString();
    clearance = { clearedAt, signature: sign(resetMessage(clearedAt)) };
  }
  for (const file of clearing) clearKillFile(file, clearance);
  const audit = new AuditLogger(config.auditLogPath, config.workspace, "operator");
  audit.log("KILLSWITCH_RESET", "ALLOW", { clearedAt: clearance.clearedAt, ...(byFinger && { by: BY_PERSON }) });
  // A running proxy that doesn't accept this turns it back on within a second.
  if (running.length > 0) await new Promise((r) => setTimeout(r, 1500));
  const back = clearing.filter((file) => fs.existsSync(file));
  if (back.length > 0) {
    throw new Error(`The kill switch is on again (${back.join(", ")}). A running proxy didn't accept this reset, or something else was stopped just now. Quit and reopen your AI apps, then run haltwing reset again.`);
  }
  console.log(`Kill switch cleared (${clearing.join(", ")})`);
  const cap = usedUpCap(config.circuitBreaker, audit);
  if (cap) console.log(`But ${cap}`);
}

function describePlan(plan: FilePlan): void {
  console.log(`\n${plan.target.client}  ${plan.target.file}`);
  if (plan.error) console.log(`  NOT CHANGED, because it can't be read: ${plan.error}`);
  else if (plan.servers.length === 0) console.log("  nothing to change");
  const label = {
    protect: "protect      ",
    update: "update       ",
    unprotect: "restore      ",
    already: "protected    ",
    remote: "not covered  ",
    builtin: "left alone   ",
  };
  for (const s of plan.servers) {
    const where = s.project ? `  (${s.project})` : "";
    const here = s.url !== undefined && isLocalAddress(s.url);
    const why = s.state === "builtin" ? "  comes with the app" : s.state !== "remote" ? "" : here ? "  runs at an address on this computer. Haltwing may be behind it or not" : "  remote server";
    const now = s.renamed ? `  gets a name of its own: ${s.renamed.to}` : s.id ? `  as ${s.id}` : "";
    console.log(`  ${here ? "not checked  " : label[s.state]}${s.name}${where}${why}${now}`);
  }
}

/** Lets a person choose their passcode if there is none yet. Returns what went wrong. */
async function offerPasscode(config: HaltwingConfig): Promise<unknown> {
  if (new OperatorGate(config.operatorFile).record()) return undefined;
  if (!isInteractive()) {
    console.log("\nStill to do, by you and not your agent: run `npx haltwing passcode` in a terminal. Until then held calls can only be denied.");
    return undefined;
  }
  console.log("\nChoose the passcode you will approve calls with. Don't give it to an agent.");
  return setPasscode(config).then(() => undefined, (err: unknown) => err);
}

/** Turns Touch ID on where there is one, if the person wants it. Returns whether it is on. */
async function offerTouchId(config: HaltwingConfig, yes: boolean): Promise<boolean> {
  const state = touchIdAppState();
  if (!config.touchId) {
    if (state !== "none" || hasTouchId()) console.log('\nTouch ID stays off, because of "touchId": false in your settings.');
    return false;
  }
  // The lid may just be closed now.
  if (state === "ready" || !hasTouchId()) return state !== "none";
  if (state === "none" && !yes) {
    if (!isInteractive()) return false;
    console.log("\nYou can approve calls with Touch ID. When one is held, a popup shows it and asks for your finger. Then you need no passcode.");
    if (!/^(y|yes)?$/i.test((await ask("Turn on Touch ID? [Y/n] ")).trim())) return false;
  }
  try {
    makeTouchIdApp();
  } catch (err) {
    console.log(`\nTouch ID couldn't be ${state === "none" ? "turned on" : "updated"}: ${err instanceof Error ? err.message.trim() : String(err)}`);
    return state !== "none";
  }
  if (state === "none") {
    console.log("\nTouch ID is on. When a call is held, a popup shows it and asks for your finger. A call that you don't answer still waits in the dashboard.");
    if (!new OperatorGate(config.operatorFile).record()) console.log("You need no passcode. To also approve with the lid closed, set one: npx haltwing passcode");
  }
  return true;
}

async function runSetup(args: string[]): Promise<void> {
  const typo = args.slice(1).find((a) => a.startsWith("-") && !["--undo", "--yes", "--dry-run"].includes(a));
  if (typo !== undefined) throw new Error(`setup doesn't know ${typo}. Nothing was changed. It takes --dry-run, --yes and --undo.`);
  const [folder, ...others] = args.slice(1).filter((a) => !a.startsWith("-"));
  if (others.length > 0) throw new Error("setup takes one folder. Nothing was changed.");
  if (folder !== undefined && args.includes("--undo")) throw new Error("setup --undo takes no folder. Nothing was changed. To take Haltwing out of a project: npx haltwing team init --undo");
  if (folder !== undefined && !fs.statSync(folder, { throwIfNoEntry: false })?.isDirectory()) throw new Error(`setup doesn't know ${folder}. Nothing was changed. There is no folder with that name here.`);
  const project = args.includes("--undo") ? null : describeClone(folder ?? process.cwd(), packageVersion());
  if (folder !== undefined && !project) throw new Error(`${shown(folder, 200)} shares no Haltwing rules: there is no .haltwing folder in it. Nothing was changed.`);
  if (process.platform === "win32" && project) {
    // The servers of the project come with Haltwing in front, so this is all that is left to do.
    if (args.includes("--dry-run")) return console.log("\nDry run: nothing was changed.");
    if (!args.includes("--yes") && !/^(y|yes)?$/i.test((await ask(`\nSet this computer up for ${project.name}? [Y/n] `)).trim())) return console.log("Nothing was changed.");
    const problem = await offerPasscode(loadConfig(writeOwnConfig()));
    if (problem) throw problem;
    return console.log(`\nReady for ${project.name}. The servers in your own settings are not covered on Windows yet.`);
  }
  if (process.platform === "win32") throw new Error("setup supports macOS and Linux for now. On Windows, wrap each server by hand.");
  const undo = args.includes("--undo");
  const targets = setupTargets();
  if (targets.length === 0 && !project) {
    if (undo && !args.includes("--dry-run") && removeTouchIdApp()) console.log("Touch ID is off again.");
    console.log("No Claude Desktop, Claude Code, Cursor or Codex config found.");
    return;
  }
  const history = undo ? undefined : readPinHistory(installedAt().config);
  const planAll = () => planSetup(targets, installedAt(), undo, haltwingHome(), history);
  const plans = planAll();
  if (project && targets.length > 0) console.log("\nYour own servers, outside of the project:");
  plans.forEach(describePlan);
  const unread = plans.filter((p) => p.error);
  /** The last thing said, so that a file that was left out isn't missed. */
  const sayUnread = () => {
    if (unread.length === 0) return;
    process.exitCode = 1;
    console.error(`\n${undo ? "Haltwing was NOT taken out of" : "NOT protected"}, because ${unread.length === 1 ? "this file" : "these files"} can't be read:`);
    for (const { target, error } of unread) console.error(`  ${target.file}\n    ${error}`);
    if (unread.some((p) => !p.target.toml)) console.error("It must be plain JSON in UTF-8, without comments or a comma after the last item.");
    console.error("Correct it, then run setup again.");
  };
  const sayRemote = () => {
    const help = undo ? "" : remoteHelp(plans, installedAt().config);
    if (!help) return;
    console.log(`\n${help}${fs.existsSync(installedAt().config) ? "" : "\n\nRun setup first. It writes the settings file that these commands use."}`);
  };
  const renamed = plans.flatMap((p) => p.servers).filter((s) => s.renamed);
  if (renamed.length > 0) {
    console.log(
      `\nSome servers shared one name, so one of them could be frozen for having other tools: ${[...new Set(renamed.map((s) => s.renamed!.from))].join(", ")}. ` +
        "Each gets its own name and pinned tools now. The first time one starts, its tools are compared with the shared ones. " +
        "A changed tool still freezes it. New and missing tools are accepted, and written to the log.",
    );
  }
  const changes = plans.filter((p) => p.after !== p.before);
  const changing = changes.flatMap(serversToChange);
  const count = changing.length;
  // The servers would refuse to start with a mistake in here, so say it while nothing has changed yet.
  if (!undo && fs.existsSync(installedAt().config)) loadConfig(installedAt().config);
  if (args.includes("--dry-run")) {
    console.log(`\nDry run: nothing was changed. ${count} ${count === 1 ? "server" : "servers"}${project ? " of your own" : ""} would be.`);
    if (!undo && touchIdAppState() === "none" && !(fs.existsSync(installedAt().config) && !loadConfig(installedAt().config).touchId) && hasTouchId()) {
      console.log("It would also turn on Touch ID, so that you can approve calls with your finger.");
    }
    sayRemote();
    return sayUnread();
  }

  const agree = async (servers: PlannedServer[]) => {
    if (args.includes("--yes")) return true;
    // Someone who only presses Enter keeps their protection.
    if (undo) return /^(y|yes)$/i.test((await ask(`\nTake Haltwing away from ${counted(servers.length, "server", "servers")}? Nothing checks ${servers.length === 1 ? "its" : "their"} calls then. [y/N] `)).trim());
    const verb = servers.every((s) => s.state === "update") ? "Update" : "Protect";
    const what = project
      ? `Set this computer up for ${project.name}${servers.length > 0 ? `, and ${verb.toLowerCase()} ${counted(servers.length, "server", "servers")} of your own` : ""}`
      : `${verb} ${counted(servers.length, "server", "servers")}`;
    return /^(y|yes)?$/i.test((await ask(`\n${what}? [Y/n] `)).trim());
  };
  if (count > 0 || project) {
    if (!args.includes("--yes") && !isInteractive()) throw new Error("Nothing was changed. Add --yes to go ahead without being asked.");
    if (!(await agree(changing))) {
      console.log("Nothing was changed.");
      return;
    }
  }

  const copied = new Set<string>();
  /** Before the new names are used, or a server would be pinned again without being compared. */
  const copyPins = (all: FilePlan[]) => {
    const pins = all.flatMap((p) => p.pins).filter((pin) => !copied.has(JSON.stringify(pin)));
    if (undo || pins.length === 0) return;
    new SchemaPinShield(loadConfig(installedAt().config).lockfilePath).copyPins(pins);
    for (const pin of pins) copied.add(JSON.stringify(pin));
  };
  if (!undo) {
    const problem = startProblem(install());
    if (problem) throw new Error(`Haltwing can't start here, so your servers wouldn't either. No app's settings were changed.\n  ${problem}`);
    copyPins(plans);
  }
  const updated: FilePlan[] = [];
  const failed = new Map<string, string>();
  for (const plan of changes) {
    const { file } = plan.target;
    const { backup, problem } = await updateFile(plan, {
      replan: planAll,
      beforeWrite: (latest) => copyPins([latest]),
      confirm: async (latest) => {
        console.log(`\n${file} changed in the meantime, and its servers are not the ones listed above any more:`);
        describePlan(latest);
        return agree(serversToChange(latest));
      },
    });
    if (problem) failed.set(file, problem);
    else if (!backup) console.log(`\n${file}\n  nothing left to change`);
    else {
      updated.push(plan);
      console.log(`\nUpdated ${file}\n  copy of the old one: ${backup}`);
    }
  }
  // Said at the end, or it would hide which files were changed and which weren't.
  const own = undo ? undefined : loadConfig(installedAt().config);
  const hadFinger = touchIdAppState() !== "none";
  const finger = own !== undefined && (await offerTouchId(own, args.includes("--yes")));
  const passcodeProblem = own && !finger ? await offerPasscode(own) : undefined;
  // An app that read its file before the change may write its old servers back.
  for (const plan of planAll()) {
    if (!updated.some((p) => p.target.file === plan.target.file) || plan.after === plan.before) continue;
    failed.set(plan.target.file, `It was updated, but then something else, probably ${plan.target.client}, changed it again: ${serversToChange(plan).map((s) => s.name).join(", ")}.`);
  }
  const finished = updated.filter((p) => !failed.has(p.target.file));
  const approve = finger ? "Held calls ask for your finger, and wait at http://127.0.0.1:8788." : "Approve calls at http://127.0.0.1:8788.";
  if (undo && unread.length === 0 && failed.size === 0 && removeTouchIdApp()) console.log("\nTouch ID is off again.");
  if (finished.length > 0) {
    const apps = finished.map((p) => (p.target.client === "Codex" ? "Codex (it also runs inside the ChatGPT app, so quit and reopen that too)" : p.target.client));
    const restart = `Restart ${apps.length > 1 ? `${apps.slice(0, -1).join(", ")} and ${apps.at(-1)}` : apps[0]}`;
    // An agent passes on what it reads here, and people run the last command they see. So it doesn't get the one that removes Haltwing.
    const more = isInteractive() ? " To take it all out: npx haltwing setup --undo" : finger ? " There is no other command to run." : "";
    console.log(undo ? `\nHaltwing is out of these settings. ${restart} to finish.` : `\n${restart} to finish. ${approve}${more}`);
  } else if (!undo && !project && plans.every((p) => !p.error && p.servers.length === 0)) {
    console.log("\nNone of these apps has an MCP server yet, so there is nothing to protect. After you add one, run setup again.");
  } else if (finger && !hadFinger && !project) console.log(`\nRestart your AI apps to finish. ${approve}`);
  else if (unread.length === 0 && failed.size === 0 && !project) console.log("\nNothing needed changing.");
  if (project) console.log(`\nThis computer is ready for ${project.name}. Open it in your AI app, and restart the app if it is open already. ${approve}`);
  sayRemote();
  if (failed.size > 0) {
    process.exitCode = 1;
    console.error(`\n${undo ? "Haltwing was NOT taken out of" : "NOT updated"}:`);
    for (const [file, problem] of failed) console.error(`  ${file}\n    ${problem}`);
    console.error("Quit the app that uses it, then run setup again.");
  }
  sayUnread();
  if (passcodeProblem) throw new Error(`\nThe passcode wasn't set: ${passcodeProblem instanceof Error ? passcodeProblem.message : String(passcodeProblem)} Run: npx haltwing passcode`);
}

function runScan(args: string[]): void {
  const failOn = getFlag(args, "--fail-on") as FindingSeverity | undefined;
  if (args.includes("--fail-on") && !SEVERITIES.includes(failOn as FindingSeverity)) {
    throw new Error(`--fail-on takes one of: ${SEVERITIES.join(", ")}`);
  }
  const paths = args.filter((a, i) => !a.startsWith("--") && args[i - 1] !== "--fail-on" && args[i - 1] !== "--config");
  const targets = paths.length ? paths.map((p) => path.resolve(p)) : args.includes("--repo") ? discoverRepoMcpConfigs(process.cwd()) : discoverLocalMcpConfigs();
  const json = args.includes("--json");
  if (targets.length === 0 && !json) {
    console.log("No MCP configs found. Pass a file: haltwing scan ./mcp.json");
    return;
  }

  const results: Array<ScanReport | { source: string; error: string }> = [];
  for (const file of targets) {
    try {
      results.push(redactReport(scanMcpConfigFile(file)));
    } catch (err) {
      results.push({ source: file, error: err instanceof Error ? err.message : String(err) });
    }
  }
  if (json) console.log(JSON.stringify(results, null, 2));
  let failing = 0;
  for (const r of results) {
    if ("error" in r) {
      process.exitCode = 2;
      console.error(`Failed to read ${oneLine(r.source)}: ${oneLine(r.error)}`);
      continue;
    }
    if (!json) printReport(r);
    for (const f of r.findings) {
      const fails = failOn !== undefined && atLeast(f, failOn);
      if (fails) failing++;
      if (process.env.GITHUB_ACTIONS === "true" && !json) {
        console.log(githubAnnotation(path.relative(process.cwd(), r.source), fs.readFileSync(r.source, "utf8"), f, fails));
      }
    }
  }
  if (failing > 0) {
    console.error(`\n${failing} ${failing === 1 ? "finding is" : "findings are"} ${failOn} or worse.`);
    process.exitCode ||= 1;
  }
}

function printReport(r: ScanReport): void {
  console.log(`\n=== HALTWING MCP RISK AUDIT: ${oneLine(r.source)} ===`);
  if (r.grade === null) console.log("No MCP servers in this file, so there is nothing to grade.");
  else console.log(`Grade: ${r.grade} (${r.score}/100) | Servers scanned: ${r.serversScanned} | Findings: ${r.findings.length}`);
  for (const f of r.findings) {
    console.log(`  [${f.severity.toUpperCase()}] ${f.code} (${oneLine(f.server ?? "global")}): ${oneLine(f.message)}`);
    console.log(`     Fix: ${oneLine(f.remediation)}`);
  }
  if (r.wrapCommands.length > 0) {
    console.log("\nRecommended Haltwing wrap commands:");
    for (const w of r.wrapCommands) console.log(`  $ ${oneLine(w)}`);
  }
}

// In CI, a line that starts with "::" is a command to the runner, and this text comes from the config.
const oneLine = (s: string) => s.replace(/[\r\n]+/g, " ");

function checkPort(port: string | undefined): void {
  if (port !== undefined && !(/^\d+$/.test(port) && Number(port) < 65536)) throw new Error(`--port takes a port number, not "${port}"`);
}

async function runTeam(args: string[]): Promise<void> {
  const [action, ...rest] = args;
  const known: Record<string, string[]> = { init: ["--dry-run", "--yes", "--undo", "--github", "--owner"], pin: ["--yes", "--per-person"], check: ["--base", "--if-present", "--approved-by"] };
  if (!Object.hasOwn(known, action ?? "")) throw new Error("Use: haltwing team init, haltwing team pin, or haltwing team check [--base <git ref>]");
  const typo = rest.find((a, i) => !["--base", "--approved-by", "--owner"].includes(rest[i - 1]) && !known[action].includes(a) && !(action === "pin" && !a.startsWith("-")));
  if (typo !== undefined) throw new Error(`team ${action} doesn't know ${typo}. Nothing was changed. It takes ${known[action].join(", ")}`);
  const cwd = process.cwd();
  const version = packageVersion();
  const has = (flag: string) => rest.includes(flag);
  if (action === "init") process.exitCode = await initTeam({ cwd, version, yes: has("--yes"), dryRun: has("--dry-run"), undo: has("--undo"), github: has("--github"), owner: getFlag(rest, "--owner") });
  else if (action === "pin") process.exitCode = await pinTeam({ cwd, version, names: rest.filter((a) => !a.startsWith("-")), yes: has("--yes"), perPerson: has("--per-person") });
  else process.exitCode = checkTeam({ cwd, base: getFlag(rest, "--base"), ifPresent: has("--if-present"), approvedBy: getFlag(rest, "--approved-by") || undefined });
}

/** The project's team rules, and a line that says whether there are any. */
function projectTeam(log: (msg: string) => void, started?: Started): Team | null {
  const folders = projectFolders();
  const team = loadTeam(folders, started);
  const files = team?.files.map((f) => shown(f, 300)).join(", ");
  if (team?.server?.closed) log(team.server.closed);
  if (team?.problem) log(`The project's rules can't be used, so every tool call is refused. ${team.problem} Fix it, run npx haltwing team check, and restart this app`);
  else if (team) log(`Team rules on: ${team.rules.count} from ${files}`);
  else if (folders.every((dir) => dir === path.parse(dir).root || dir === os.homedir())) log(`This app doesn't say which project is open, so a ${TEAM_FILE} can't count here`);
  return team;
}

/** For the proxies that a person starts in a terminal, and so sees fail. */
function projectTeamOrStop(): Team | null {
  const team = projectTeam(console.log);
  if (team?.problem) throw new Error("Not started.");
  return team;
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const cmd = args[0];

  if (!cmd || cmd === "-h" || cmd === "--help") {
    printHelp();
    return;
  }

  // Only Haltwing's own flags count, not the wrapped server's.
  const own = args.includes("--") ? args.slice(0, args.indexOf("--")) : args;
  if (own.includes("--help") || own.includes("-h")) {
    printHelp();
    return;
  }

  if (cmd === "--version" || cmd === "-v") {
    console.log(packageVersion());
    return;
  }

  const major = Number.parseInt(process.versions.node, 10);
  // Stopping everything and taking Haltwing back out must work wherever it once got to.
  if (major < 20 && cmd !== "kill" && !(cmd === "setup" && args.includes("--undo"))) {
    throw new Error(`Haltwing needs Node 20 or newer, and this is Node ${process.versions.node}. Nothing was changed. Update Node: https://nodejs.org`);
  }

  if (cmd === "init") {
    const dest = path.resolve(process.cwd(), "haltwing.config.json");
    if (fs.existsSync(dest)) {
      console.error(`Config already exists at ${dest}`);
      process.exit(1);
    }
    // This file tends to get committed, so no tokens from the environment and no home folder.
    const { operatorFile: _, ...defaults } = DEFAULT_CONFIG;
    const template = { ...defaults, slackWebhookUrl: "", slackSigningSecret: "", telegramBotToken: "", telegramChatId: "", controlPlaneWebhookUrl: "" };
    fs.writeFileSync(dest, JSON.stringify(template, null, 2) + "\n", "utf8");
    console.log(`Created ${dest}`);
    return;
  }

  if (cmd === "scan") return runScan(args.slice(1));
  if (cmd === "setup") return runSetup(args);
  if (cmd === "team") return runTeam(args.slice(1));

  // Written by `team init` into the MCP config of a repository, so nothing of that repository may choose the settings.
  const forProject = cmd === "wrap" && own.includes("--team");
  if (forProject && own.includes("--config")) throw new Error("wrap --team always uses your own settings, so it takes no --config. Not started.");
  const configPath = getFlag(own, "--config") ?? sharedConfig(cmd);
  if (cmd === "kill") {
    const reason = args.slice(1).filter((a, i, rest) => a !== "--config" && rest[i - 1] !== "--config").join(" ");
    return killEverything(configPath, reason || "Manual CLI kill switch engaged");
  }
  const config = forProject ? loadOwnConfig() : loadConfig(configPath);
  config.agentId = getFlag(own, "--agent") ?? config.agentId;

  if (cmd === "passcode") return setPasscode(config);

  if (cmd === "reset") return resetEverything(config);

  if (cmd === "unpin") {
    const typo = args.slice(1).find((a) => a.startsWith("-") && a !== "--config" && a !== "--agent");
    if (typo) throw new Error(`unpin doesn't know ${typo}. Nothing was changed.`);
    const serverId = args.slice(1).find((a, i, rest) => !a.startsWith("--") && !["--config", "--agent"].includes(rest[i - 1]));
    if (serverId === "") throw new Error("That server name is empty. Nothing was changed.");
    const pin = new SchemaPinShield(config.lockfilePath);
    const known = pin.names();
    if (serverId && !known.includes(serverId)) {
      throw new Error(`No server is pinned as "${serverId}". Nothing was changed. ${known.length > 0 ? `Pinned are: ${known.join(", ")}` : "Nothing is pinned yet."}`);
    }
    pin.resetServer(serverId);
    console.log(serverId ? `Unpinned server "${serverId}"` : "Cleared all pinned MCP schemas");
    console.log("Restart the AI app to pin the tools it has now.");
    return;
  }

  if (cmd === "verify-audit") {
    const target = args[1] && !args[1].startsWith("--") ? args[1] : config.auditLogPath;
    const res = verifyAuditLog(target);
    if (res.valid) {
      console.log(`OK — Audit chain verified (${res.totalEntries} tamper-evident entries).`);
    } else {
      console.error(`FAILED — ${res.error}`);
      process.exit(1);
    }
    return;
  }

  if (cmd === "mcp-http" || cmd === "llm-proxy") checkPort(getFlag(args, "--port"));

  if (cmd === "mcp-http") {
    const upstream = getFlag(args, "--upstream");
    if (!upstream) {
      console.error("Usage: haltwing mcp-http --upstream <url> [--name <serverId>] [--port 8789]");
      process.exit(1);
    }
    const port = Number(getFlag(args, "--port") ?? "8789");
    const serverId = getFlag(args, "--name") ?? new URL(upstream).hostname;
    const enableAirlockUi = !args.includes("--no-ui");
    const team = projectTeamOrStop();
    registerRunning({ serverId, killSwitchFile: config.killSwitchFile, operatorFile: config.operatorFile, touchId: takesFinger(config) });
    const handle = await startMcpHttpProxy({
      serverId,
      port,
      upstreamUrl: upstream,
      config,
      enableAirlockUi,
      team,
    });
    console.log(`HALTWING Streamable-HTTP MCP Proxy listening on ${handle.url} -> ${upstream}`);
    if (handle.uiUrl) console.log(`Airlock dashboard live at ${handle.uiUrl}`);
    return;
  }

  if (cmd === "llm-proxy") {
    const upstream = getFlag(args, "--upstream") ?? "https://api.openai.com";
    const port = Number(getFlag(args, "--port") ?? "8787");
    const enableAirlockUi = !args.includes("--no-ui");
    const team = projectTeamOrStop();
    registerRunning({ serverId: "llm-proxy", killSwitchFile: config.killSwitchFile, operatorFile: config.operatorFile, touchId: takesFinger(config) });
    const handle = await startLlmHttpProxy({ port, upstreamBaseUrl: upstream, config, enableAirlockUi, team });
    console.log(`HALTWING LLM Proxy listening on ${handle.url} -> ${upstream}`);
    if (handle.uiUrl) console.log(`Airlock dashboard live at ${handle.uiUrl}`);
    console.log(`Settings: ${configPath ?? (fs.existsSync("haltwing.config.json") ? path.resolve("haltwing.config.json") : "the defaults")}`);
    console.log(
      `Caps: $${config.circuitBreaker.maxSpendUsdPerHour}/hr | $${config.circuitBreaker.maxSpendUsdPerDay}/day | max ${config.circuitBreaker.maxErrorsInWindow} errors/${config.circuitBreaker.windowMs / 1000}s`,
    );
    for (const [key, cap] of Object.entries(team?.caps ?? {})) console.log(`From the team file: ${key} $${cap}. The lower one counts.`);
    return;
  }

  if (cmd === "wrap") {
    const sep = args.indexOf("--");
    if (sep === -1 || sep + 1 >= args.length) {
      console.error("Usage: haltwing wrap [--name <serverId>] -- <command> [args...]");
      process.exit(1);
    }
    const targetCmd = args[sep + 1];
    const targetArgs = args.slice(sep + 2);
    const name = getFlag(args.slice(0, sep), "--name") ?? path.basename(targetCmd);
    const team = projectTeam((msg) => void process.stderr.write(`[haltwing] ${msg}\n`), forProject ? { name, command: args.slice(sep + 1) } : undefined);
    const serverId = team?.server?.id ?? name;
    const enableAirlockUi = !args.slice(0, sep).includes("--no-ui");

    registerRunning({ serverId, killSwitchFile: config.killSwitchFile, operatorFile: config.operatorFile, touchId: takesFinger(config) });
    const proxy = new McpStdioProxy({
      serverId,
      command: targetCmd,
      args: targetArgs,
      config,
      enableAirlockUi,
      team,
    });
    await proxy.startStdio();
    return;
  }

  console.error(`Unknown command: ${cmd}`);
  printHelp();
  process.exit(1);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
