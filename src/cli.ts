#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { AuditLogger, verifyAuditLog } from "./audit/logger.js";
import { DEFAULT_CONFIG, loadConfig } from "./config.js";
import { startLlmHttpProxy } from "./proxy/llm-http.js";
import { startMcpHttpProxy } from "./proxy/mcp-http.js";
import { McpStdioProxy } from "./proxy/mcp-stdio.js";
import { CircuitBreakerShield } from "./shields/circuit-breaker.js";
import { createOperatorRecord, haltwingHome, OperatorGate, resetMessage, saveOperatorRecord, unlockOperator } from "./shields/operator.js";
import { atLeast, githubAnnotation, redactReport, SEVERITIES } from "./shields/scan-output.js";
import { discoverLocalMcpConfigs, discoverRepoMcpConfigs, scanMcpConfigFile, type FindingSeverity, type ScanReport } from "./shields/scanner.js";
import { SchemaPinShield } from "./shields/schema-pin.js";
import { applyPlan, install, installedAt, planSetup, setupTargets, type FilePlan } from "./setup.js";
import { ask, isInteractive } from "./util/prompt.js";
import type { HaltwingConfig } from "./types.js";

function printHelp(): void {
  console.log(`
HALTWING — Zero-dependency MCP & AI-Agent Kill-Switch Firewall

Usage:
  haltwing init
      Write a default haltwing.config.json into the current directory.

  haltwing setup [--dry-run] [--yes] [--undo]
      Protect every local MCP server in Claude Desktop, Claude Code and Cursor.
      After an upgrade, run it again to move them to the new version.
      Shows the changes and asks first, and keeps a copy of each file it edits.

  haltwing passcode
      Set the operator passcode that approving a call and resetting the kill switch need.

  haltwing wrap [--name <serverId>] [--agent <id>] [--config <path>] [--no-ui] -- <cmd> [args...]
      Wrap any stdio MCP server with anti-rug-pull pinning, spend/loop circuit breaker,
      and 1-tap Airlock approvals (http://127.0.0.1:8788 + Telegram/Slack).

  haltwing mcp-http --upstream <url> [--name <serverId>] [--port 8789] [--config <path>] [--no-ui]
      Proxy any remote Streamable HTTP MCP server (n8n, Stripe, Supabase, etc.)
      with all 3 Haltwing shields enabled.

  haltwing llm-proxy --upstream <url> [--port 8787] [--config <path>] [--no-ui]
      Run a drop-in OpenAI/Anthropic HTTP proxy enforcing hard dollar caps & 429 loop cutoffs.

  haltwing scan [path...] [--repo] [--json] [--fail-on low|medium|high|critical]
      Audit local Claude Desktop / Cursor / project mcp.json files for leaked secrets,
      unpinned npx rug-pull vectors, and unprotected high-privilege MCP servers.
      --repo checks every MCP config under the current folder instead. With --fail-on the exit
      code is 1 if anything is at least that serious. An unreadable file always exits 2.

  haltwing kill [reason]
      Immediately engage the global HALTWING_KILLSWITCH file across all active proxies.

  haltwing reset
      Lift the kill switch and reset circuit breaker state. Asks for your passcode.

  haltwing unpin [serverId]
      Clear pinned MCP tool hashes from haltwing.lock.json.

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
 * anywhere has to reach them, unless the current folder has a config of its own.
 */
function sharedConfig(cmd: string): string | undefined {
  if (!["kill", "reset", "unpin", "verify-audit", "passcode"].includes(cmd)) return undefined;
  if (fs.existsSync(path.resolve(process.cwd(), "haltwing.config.json"))) return undefined;
  const shared = path.join(haltwingHome(), "haltwing.config.json");
  return fs.existsSync(shared) ? shared : undefined;
}

/** Creates or changes the passcode. Needs a real terminal, so an agent can't set one by accident. */
async function setPasscode(operatorFile: string): Promise<void> {
  if (!isInteractive()) throw new Error("Run `haltwing passcode` yourself, in a terminal. Your agent should not know the passcode.");
  const current = new OperatorGate(operatorFile).record();
  if (current && !unlockOperator(current, await ask("Current passcode: ", { hidden: true }))) throw new Error("That isn't the current passcode.");
  const passcode = await ask("New passcode, at least 12 characters: ", { hidden: true });
  const record = createOperatorRecord(passcode);
  if ((await ask("Again: ", { hidden: true })) !== passcode) throw new Error("Those didn't match. Nothing was changed.");
  saveOperatorRecord(operatorFile, record);
  console.log(`Passcode set. Only a public key was stored, in ${operatorFile}`);
  if (current) console.log("Restart your AI apps: proxies that are already running still expect the old one.");
}

function describePlan(plan: FilePlan): void {
  console.log(`\n${plan.target.client}  ${plan.target.file}`);
  if (plan.error) console.log(`  skipped, because it can't be read: ${plan.error}`);
  else if (plan.servers.length === 0) console.log("  nothing to change");
  const label = {
    protect: "protect      ",
    update: "update       ",
    unprotect: "restore      ",
    already: "protected    ",
    remote: "not covered  ",
  };
  for (const s of plan.servers) {
    const where = s.project ? `  (${s.project})` : "";
    const why = s.state === "remote" ? "  remote server, run it through `haltwing mcp-http`" : "";
    console.log(`  ${label[s.state]}${s.name}${where}${why}`);
  }
}

async function runSetup(args: string[]): Promise<void> {
  if (process.platform === "win32") throw new Error("setup supports macOS and Linux for now. On Windows, wrap each server by hand.");
  const undo = args.includes("--undo");
  const targets = setupTargets();
  if (targets.length === 0) {
    console.log("No Claude Desktop, Claude Code or Cursor config found.");
    return;
  }
  const plans = planSetup(targets, installedAt(), undo);
  plans.forEach(describePlan);
  const changes = plans.filter((p) => p.after !== p.before);
  const changing = changes.flatMap((p) => p.servers).filter((s) => ["protect", "update", "unprotect"].includes(s.state));
  const count = changing.length;
  // The servers would refuse to start with a mistake in here, so say it while nothing has changed yet.
  if (!undo && fs.existsSync(installedAt().config)) loadConfig(installedAt().config);
  if (args.includes("--dry-run")) {
    console.log(`\nDry run: nothing was changed. ${count} ${count === 1 ? "server" : "servers"} would be.`);
    return;
  }

  if (count > 0 && !args.includes("--yes")) {
    if (!isInteractive()) throw new Error("Nothing was changed. Add --yes to go ahead without being asked.");
    const question = `\n${undo ? "Restore" : changing.every((s) => s.state === "update") ? "Update" : "Protect"} ${count} ${count === 1 ? "server" : "servers"}? [Y/n] `;
    if (!/^(y|yes)?$/i.test((await ask(question)).trim())) {
      console.log("Nothing was changed.");
      return;
    }
  }

  if (!undo) install();
  let failed = false;
  for (const plan of changes) {
    try {
      console.log(`\nUpdated ${plan.target.file}\n  copy of the old one: ${applyPlan(plan)}`);
    } catch (err) {
      failed = true;
      console.error(err instanceof Error ? err.message : String(err));
    }
  }
  if (!undo) {
    const { operatorFile } = loadConfig(installedAt().config);
    if (!new OperatorGate(operatorFile).record()) {
      if (isInteractive()) {
        console.log("\nChoose the passcode you will approve calls with. Don't give it to an agent.");
        await setPasscode(operatorFile);
      } else {
        console.log("\nStill to do, by you and not your agent: run `haltwing passcode` in a terminal. Until then held calls can only be denied.");
      }
    }
  }
  if (count > 0) console.log("\nRestart the apps above to finish." + (undo ? "" : " Approve calls at http://127.0.0.1:8788. To take it all out: haltwing setup --undo"));
  else console.log("\nNothing needed changing.");
  if (failed) process.exitCode = 1;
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
      console.error(`Failed to read ${r.source}: ${r.error}`);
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
  console.log(`\n=== HALTWING MCP RISK AUDIT: ${r.source} ===`);
  console.log(`Grade: ${r.grade} (${r.score}/100) | Servers scanned: ${r.serversScanned} | Findings: ${r.findings.length}`);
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

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const cmd = args[0];

  if (!cmd || cmd === "-h" || cmd === "--help") {
    printHelp();
    return;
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

  // Only Haltwing's own flags count, not the wrapped server's.
  const own = args.includes("--") ? args.slice(0, args.indexOf("--")) : args;
  let config: HaltwingConfig;
  try {
    // An emergency stop only needs to know where the kill switch is, so other mistakes don't matter.
    config = loadConfig(getFlag(own, "--config") ?? sharedConfig(cmd), { validate: cmd !== "kill" });
  } catch (err) {
    if (cmd !== "kill") throw err;
    throw new Error(
      `NOT stopped: ${err instanceof Error ? err.message : String(err)}\n` +
        "Running proxies still know their kill switch file. Create it yourself, for example: touch HALTWING_KILLSWITCH, in the folder of that config.",
    );
  }
  config.agentId = getFlag(own, "--agent") ?? config.agentId;

  if (cmd === "passcode") return setPasscode(config.operatorFile);

  if (cmd === "kill") {
    const reason = args.slice(1).filter((a, i, rest) => a !== "--config" && rest[i - 1] !== "--config").join(" ") || "Manual CLI kill switch engaged";
    const circuit = new CircuitBreakerShield(config.circuitBreaker, config.killSwitchFile);
    circuit.engageKillSwitch(reason);
    if (!fs.existsSync(config.killSwitchFile)) throw new Error("The kill switch could not be saved, so running proxies were NOT stopped.");
    console.log(`KILL SWITCH ENGAGED: ${config.killSwitchFile} (${reason})`);
    return;
  }

  if (cmd === "reset") {
    const operator = new OperatorGate(config.operatorFile);
    const circuit = new CircuitBreakerShield(config.circuitBreaker, config.killSwitchFile, operator);
    if (!circuit.isKillSwitchEngaged()) {
      console.log(`The kill switch is not on (${config.killSwitchFile})`);
      return;
    }
    const record = operator.record();
    if (!record) throw new Error("Set an operator passcode first. Run: haltwing passcode");
    const sign = unlockOperator(record, await ask("Passcode: ", { hidden: true }));
    if (!sign) throw new Error("Wrong passcode. The kill switch is still on.");
    const clearedAt = new Date().toISOString();
    circuit.resetKillSwitch({ clearedAt, signature: sign(resetMessage(clearedAt)) });
    new AuditLogger(config.auditLogPath, config.workspace, "operator").log("KILLSWITCH_RESET", "ALLOW", { clearedAt });
    console.log(`Kill switch cleared (${config.killSwitchFile})`);
    return;
  }

  if (cmd === "unpin") {
    const serverId = args[1]?.startsWith("--") ? undefined : args[1];
    const pin = new SchemaPinShield(config.lockfilePath);
    pin.resetServer(serverId);
    console.log(serverId ? `Unpinned server "${serverId}"` : "Cleared all pinned MCP schemas");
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
    const handle = await startMcpHttpProxy({
      serverId,
      port,
      upstreamUrl: upstream,
      config,
      enableAirlockUi,
    });
    console.log(`HALTWING Streamable-HTTP MCP Proxy listening on ${handle.url} -> ${upstream}`);
    if (handle.uiUrl) console.log(`Airlock dashboard live at ${handle.uiUrl}`);
    return;
  }

  if (cmd === "llm-proxy") {
    const upstream = getFlag(args, "--upstream") ?? "https://api.openai.com";
    const port = Number(getFlag(args, "--port") ?? "8787");
    const enableAirlockUi = !args.includes("--no-ui");
    const handle = await startLlmHttpProxy({ port, upstreamBaseUrl: upstream, config, enableAirlockUi });
    console.log(`HALTWING LLM Proxy listening on ${handle.url} -> ${upstream}`);
    if (handle.uiUrl) console.log(`Airlock dashboard live at ${handle.uiUrl}`);
    console.log(
      `Caps: $${config.circuitBreaker.maxSpendUsdPerHour}/hr | $${config.circuitBreaker.maxSpendUsdPerDay}/day | max ${config.circuitBreaker.maxErrorsInWindow} errors/${config.circuitBreaker.windowMs / 1000}s`,
    );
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
    const serverId = getFlag(args.slice(0, sep), "--name") ?? path.basename(targetCmd);
    const enableAirlockUi = !args.slice(0, sep).includes("--no-ui");

    const proxy = new McpStdioProxy({
      serverId,
      command: targetCmd,
      args: targetArgs,
      config,
      enableAirlockUi,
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
