// The real commands, as processes: killed, paused, crashed, flooded, and sharing a config.
import "./home.js";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import test, { type TestContext } from "node:test";
import { fileURLToPath } from "node:url";
import { verifyAuditLog } from "../src/audit/logger.js";
import { createOperatorRecord, approvalMessage, saveOperatorRecord, unlockOperator } from "../src/shields/operator.js";
import { TelegramApprovalBridge } from "../src/shields/telegram.js";
import type { HaltwingConfig, PendingApproval } from "../src/types.js";
import { call, DROP, serve, setup, until } from "./helpers.js";

const CLI = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../src/cli.js");

/** Writes every line it gets to a file, so a test can see what really reached it. */
const SERVER = `
const fs = require("fs"); let rest = "";
const send = (m) => process.stdout.write(JSON.stringify(m) + "\\n");
process.stdin.on("end", () => process.exit(0));
process.stdin.on("data", (d) => {
  rest += d; let i;
  while ((i = rest.indexOf("\\n")) >= 0) {
    const line = rest.slice(0, i); rest = rest.slice(i + 1); fs.appendFileSync(process.argv[2], line + "\\n");
    const m = JSON.parse(line);
    if (m.params?.arguments?.crash) process.exit(3);
    if (m.id !== undefined) send({ jsonrpc: "2.0", id: m.id, result: { text: "a\\u2028b", env: Object.keys(process.env).filter((k) => k.startsWith("HALTWING_")) } });
  }
});`;

function wrap(t: TestContext, dir: string, file: string, name = "s") {
  const script = path.join(dir, "server.cjs");
  const log = path.join(dir, `${name}.seen`);
  fs.writeFileSync(script, SERVER);
  fs.writeFileSync(log, "");
  const proc: ChildProcess = spawn(process.execPath, [CLI, "wrap", "--name", name, "--config", file, "--", process.execPath, script, log], {
    stdio: "pipe",
    env: { ...process.env, HALTWING_SLACK_SIGNING_SECRET: "secret", HALTWING_TELEGRAM_BOT_TOKEN: "" },
  });
  t.after(() => void proc.kill("SIGKILL"));
  let out = "";
  let err = "";
  proc.stdout!.on("data", (d) => (out += String(d)));
  proc.stderr!.on("data", (d) => (err += String(d)));
  const exited = new Promise<number | null>((r) => proc.on("exit", r));
  return {
    proc,
    exited,
    replies: () => out.split("\n").filter(Boolean),
    seen: () => fs.readFileSync(log, "utf8").split("\n").filter(Boolean),
    send: (m: unknown) => void proc.stdin!.write((typeof m === "string" ? m : JSON.stringify(m)) + "\n"),
    url: () => until("the dashboard", () => err.match(/live at (http:\S+)/)?.[1]),
  };
}

function withPasscode(config: HaltwingConfig) {
  const record = createOperatorRecord("correct horse battery");
  saveOperatorRecord(config.operatorFile, record);
  const sign = unlockOperator(record, "correct horse battery")!;
  return (url: string, a: PendingApproval) =>
    fetch(`${url}/api/approvals/${a.id}/decide`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ decision: "approved", signature: sign(approvalMessage(a)) }),
    }).then((r) => r.status);
}

const pendingAt = async (url: string) => ((await (await fetch(`${url}/api/state`)).json()) as { pending: PendingApproval[] }).pending;

test("messages pass through exactly, whatever is in them", async (t) => {
  const { dir, file } = setup(t);
  const p = wrap(t, dir, file);
  p.send('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"q","arguments":{"id":9007199254740993}}}');
  p.send(call(2, { text: "line\u2028separator" }));
  p.send(call(3, { big: "z".repeat(5_000_000) }));
  p.send(`${"[".repeat(200_000)}${"]".repeat(200_000)}`);
  p.send(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"q","arguments":${'{"a":'.repeat(20_000)}1${"}".repeat(20_000)}}}`);
  p.send('{"jsonrpc":"2.0","id":5,"method":"ping","method":"tools/call"}');
  p.send('{"jsonrpc":"2.0","id":6,"method":"ping","Method":"tools/call"}');
  p.send({ jsonrpc: "2.0", id: 7, method: "tools/call", params: { name: ["q"], arguments: DROP } });
  p.send(call(8, { a: 1 }));
  await until("the last answer", () => p.replies().some((l) => l.includes('"id":8')));
  assert.ok(p.seen()[0].includes("9007199254740993"), "a 64-bit id isn't rounded");
  assert.deepEqual(p.seen().map((l) => (JSON.parse(l) as { id: number }).id), [1, 2, 3, 8]);
  for (const line of p.replies()) assert.doesNotThrow(() => JSON.parse(line));
  assert.ok(p.replies().some((l) => l.includes('"env":[]')), "the server isn't given the secrets that approve calls");
});

test("many calls at once, through several proxies on one config", async (t) => {
  const { dir, config, file } = setup(t);
  const all = ["a", "b", "c"].map((name) => wrap(t, dir, file, name));
  // Left behind by a proxy that crashed. They all find it at once, and only one may take it over.
  fs.writeFileSync(`${config.auditLogPath}.lock`, "");
  fs.utimesSync(`${config.auditLogPath}.lock`, 1, 1);
  for (const p of all) for (let i = 0; i < 200; i++) p.send(call(i, { i }));
  await until("600 answers", () => all.every((p) => p.replies().length === 200), 20_000);
  assert.deepEqual(verifyAuditLog(config.auditLogPath), { valid: true, totalEntries: 600 });
  fs.writeFileSync(config.killSwitchFile, "");
  for (const p of all) p.send(call(999, { stop: 1 }));
  await until("the refusals", () => all.every((p) => p.replies().length === 201));
  for (const p of all) assert.equal(p.seen().length, 200, "one kill stops all of them");
});

test("a held call dies with its proxy, its client or its server", async (t) => {
  const { dir, config, file } = setup(t, { approvalTimeoutMs: 20_000 });
  const approve = withPasscode(config);
  const [killed, left, watcher] = ["killed", "left", "watcher"].map((name) => wrap(t, dir, file, name));
  const urls = await Promise.all([killed, left, watcher].map((p) => p.url()));
  killed.send(call(1, DROP));
  left.send(call(1, DROP));
  await until("both in one console", async () => (await pendingAt(urls[2])).length === 2);
  const [a, b] = await pendingAt(urls[2]);
  killed.proc.kill("SIGKILL");
  left.proc.stdin!.end();
  await Promise.all([killed.exited, left.exited]);
  assert.deepEqual([await approve(urls[2], a), await approve(urls[2], b)], [404, 404]);
  assert.deepEqual([killed.seen().length, left.seen().length], [0, 0]);

  watcher.send(call(1, DROP));
  await until("the hold", async () => (await pendingAt(urls[2])).length === 1);
  watcher.send(call(2, { crash: true }));
  assert.equal(await watcher.exited, 3, "the server's own exit code");
  assert.ok(!watcher.seen().some((l) => l.includes("DROP")));
  assert.equal(verifyAuditLog(config.auditLogPath).valid, true);
});

test("a proxy that was paused past the deadline refuses the approval it wakes up to", async (t) => {
  const { dir, config, file } = setup(t, { approvalTimeoutMs: 600 });
  const approve = withPasscode(config);
  const p = wrap(t, dir, file);
  const url = await p.url();
  p.send(call(1, DROP));
  const [held] = await until("the hold", async () => ((await pendingAt(url)).length ? pendingAt(url) : null));
  p.proc.kill("SIGSTOP");
  const late = approve(url, held);
  await new Promise((r) => setTimeout(r, 900));
  p.proc.kill("SIGCONT");
  assert.equal(await late, 404);
  await until("the timeout", () => p.replies().some((l) => l.includes("TIMED_OUT")));
  assert.equal(p.seen().length, 0);
});

test("two approvals at the same moment run the call once", async (t) => {
  const { dir, config, file } = setup(t);
  const approve = withPasscode(config);
  const [p, other] = [wrap(t, dir, file, "one"), wrap(t, dir, file, "two")];
  const urls = [await p.url(), await other.url()];
  p.send(call(1, DROP));
  const [held] = await until("the hold", async () => ((await pendingAt(urls[1])).length ? pendingAt(urls[1]) : null));
  const answers = await Promise.all([approve(urls[0], held), approve(urls[1], held), approve(urls[0], held)]);
  assert.deepEqual(answers.sort(), [200, 404, 404]);
  await until("the answer", () => p.replies().length === 1);
  assert.equal(p.seen().length, 1);
});

test("one Telegram bot serves several proxies", async (t) => {
  // Hands out updates until they are confirmed, as Telegram does.
  const updates: Array<{ update_id: number }> = [];
  const api = await serve(t, (req, res) => {
    const offset = Number(new URL(req.url!, "http://x").searchParams.get("offset") ?? 0);
    res.end(JSON.stringify({ ok: true, result: req.url!.includes("getUpdates") ? updates.filter((u) => u.update_id >= offset) : {} }));
  });
  const got: string[] = [];
  for (const name of ["a", "b", "c"]) {
    const bridge = new TelegramApprovalBridge({
      botToken: "t", chatId: "7", apiBaseUrl: api,
      onDecision: (id, decision) => (id === `apr_${name}` ? (got.push(`${name}:${decision}`), "applied") : "unknown"),
    });
    bridge.ensurePolling();
    t.after(() => bridge.stop());
  }
  ["a", "b", "c", "a"].forEach((name, i) =>
    updates.push({ update_id: i + 1, callback_query: { id: `${i}`, message: { chat: { id: 7 } }, data: `denied:apr_${name}` } } as { update_id: number }),
  );
  await until("each proxy's own decisions", () => got.length >= 4, 8000);
  await new Promise((r) => setTimeout(r, 1300));
  assert.deepEqual(got.sort(), ["a:denied", "a:denied", "b:denied", "c:denied"], "each once");
});

test("a port that is taken is reported by name", async (t) => {
  const { dir, file } = setup(t);
  const url = await serve(t, (_req, res) => res.end());
  const { port } = new URL(url);
  const p = spawn(process.execPath, [CLI, "mcp-http", "--upstream", url, "--port", port, "--config", file], { cwd: dir, stdio: "pipe" });
  let err = "";
  p.stderr.on("data", (d) => (err += String(d)));
  assert.equal(await new Promise((r) => p.on("close", r)), 1);
  assert.match(err, new RegExp(`Port ${port} is already in use`));
});
