// Approving with a finger, with a fake app in place of the popup of macOS.
import "./home.js";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import test, { type TestContext } from "node:test";
import { fileURLToPath } from "node:url";
import { startAirlockServer } from "../src/proxy/airlock-ui.js";
import { peerDirectory, PeerRegistry } from "../src/proxy/peers.js";
import { ApprovalAirlock } from "../src/shields/approval.js";
import { approvalMessage, createOperatorRecord, haltwingHome, OperatorGate, resetMessage, saveOperatorRecord, unlockOperator } from "../src/shields/operator.js";
import { userKillFile } from "../src/shields/running.js";
import { popupText, POPUPS_A_MINUTE, TouchId } from "../src/shields/touch-id.js";
import { appBinary, touchIdApp, touchIdAppState } from "../src/shields/touch-id-app.js";
import type { PendingApproval } from "../src/types.js";
import { fakeTouchId, says } from "./fake-touch-id.js";
import { call, DROP, post, setup, stdio, until } from "./helpers.js";

const CLI = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../src/cli.js");
const MOCK_DB = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../examples/mock-postgres-mcp.js");
const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));
const PASSCODE = "correct horse battery";

/** An Airlock on its own, as in one proxy. */
function airlockOf(t: TestContext, { timeoutMs = 8000, isKilled = (): boolean => false } = {}) {
  const log: string[] = [];
  const pages: string[] = [];
  const touchId = new TouchId(true, (msg) => log.push(msg), (url) => void pages.push(url));
  const airlock = new ApprovalAirlock({ timeoutMs, airlockBaseUrl: "http://127.0.0.1:1", onKill: () => {}, isKilled, touchId });
  t.after(() => airlock.stop());
  const hold = (sql = "DROP TABLE users;") =>
    airlock.requestApproval({ workspace: "w", agentId: "agent", serverId: "db", toolName: "query_db", redactedArgs: JSON.stringify({ sql }), ruleId: "r", ruleDescription: "d", severity: "critical" });
  return { airlock, touchId, hold, log, pages, pending: () => airlock.listPending() };
}

test("a finger approves that one call, Deny denies it, and the log says it was Touch ID", async (t) => {
  const app = fakeTouchId(t, `if [ $N = 1 ]; then ${says("approved")}; else ${says("denied", { code: -2 })}; fi`);
  const { config } = setup(t);
  const s = stdio(config);
  t.after(() => s.proxy.airlock.stop());
  await s.fromClient(call(1, DROP));
  assert.equal(s.toServer.length, 1);
  await s.fromClient(call(2, DROP));
  assert.equal(s.toServer.length, 1);
  assert.equal(app.opened(), 2);
  const decided = s.proxy.audit.getRecent(20).filter((e) => e.event === "APPROVAL_DECIDED").map((e) => [e.details.decision, e.details.decidedBy]);
  assert.deepEqual(decided.sort(), [["approved", "operator:touch-id"], ["denied", "operator:touch-id"]]);
});

test("a popup that closes, crashes or says something odd decides nothing", async (t) => {
  const odd = [says("closed"), "exit 1", "kill -9 $$", "echo approved", `echo '{"answer":true}'`, `echo '{"answer":"approved"'`, `${says("approved")}; exit 1`, `${says("approved")}; ${says("approved")}`, "", says("yes")];
  for (const script of odd) {
    const app = fakeTouchId(t, script);
    const x = airlockOf(t, { timeoutMs: 500 });
    const held = x.hold();
    await until("the popup", () => app.opened() === 1);
    await wait(150);
    assert.equal(x.pending().length, 1, `still held: ${script}`);
    assert.equal((await held).decision, "timed_out", script);
  }
});

test("only one popup at a time, and each finger counts for one call", async (t) => {
  const app = fakeTouchId(t, `sleep 0.3; ${says("approved")}`);
  // Two proxies, as far as the popups are concerned.
  const [a, b] = [airlockOf(t), airlockOf(t)];
  const calls = [a.hold("DROP TABLE a;"), b.hold("DROP TABLE b;"), a.hold("DROP TABLE c;")];
  await until("the first popup", () => app.opened() === 1);
  await wait(150);
  assert.equal(app.opened(), 1);
  assert.deepEqual((await Promise.all(calls)).map((c) => c.decision), ["approved", "approved", "approved"]);
  assert.equal(app.opened(), 3);
  assert.equal(app.twoAtOnce(), false);
});

test("a call that is answered on the page takes its popup away, and a late finger does nothing", async (t) => {
  const app = fakeTouchId(t, `sleep 0.5; echo late >> "$DIR/late"; ${says("approved")}`);
  const x = airlockOf(t);
  const held = x.hold();
  await until("the popup", () => app.opened() === 1 && x.pending()[0].touchId === "asking");
  x.airlock.decide(x.pending()[0].id, "denied", "operator:dashboard");
  assert.equal((await held).decision, "denied");
  await wait(700);
  assert.equal(x.airlock.listHistory()[0].status, "denied");
  assert.equal(x.airlock.listHistory()[0].touchId, undefined);
  assert.ok(!fs.existsSync(path.join(app.dir, "late")), "the popup was closed");
});

test("the kill switch takes the popup away, and nothing asks while it is on", async (t) => {
  const app = fakeTouchId(t, `sleep 1; ${says("approved")}`);
  let killed = false;
  const x = airlockOf(t, { timeoutMs: 2500, isKilled: () => killed });
  const first = x.hold();
  await until("the popup", () => app.opened() === 1);
  killed = true;
  const second = x.hold();
  assert.equal((await first).decision, "timed_out");
  assert.equal((await second).decision, "timed_out");
  assert.equal(app.opened(), 1);
});

test("after a few popups in a minute calls wait in the dashboard, where a person can still ask for one", async (t) => {
  const app = fakeTouchId(t, `if [ $N -le ${POPUPS_A_MINUTE} ]; then ${says("denied", { code: -2 })}; else ${says("approved")}; fi`);
  const x = airlockOf(t);
  for (let i = 0; i < POPUPS_A_MINUTE; i++) assert.equal((await x.hold()).decision, "denied");
  const held = x.hold();
  await until("the call to be left alone", () => x.pending()[0]?.touchId === "enough");
  await wait(1300);
  assert.equal(app.opened(), POPUPS_A_MINUTE, "no popup by itself");
  const y = airlockOf(t);
  void y.hold();
  await until("the same in another proxy", () => y.pending()[0]?.touchId === "enough");
  assert.equal(x.airlock.askTouchId(x.pending()[0].id), true);
  assert.equal((await held).decision, "approved");
  assert.equal(x.airlock.askTouchId("apr_other"), false);
});

test("See the whole call opens the dashboard, and the call stays held", async (t) => {
  fakeTouchId(t, says("open", { code: -3 }));
  const x = airlockOf(t);
  void x.hold();
  await until("the page", () => x.pages.length === 1);
  assert.deepEqual(x.pages, ["http://127.0.0.1:1"]);
  assert.equal(x.pending().length, 1);
});

test("when no popup can be shown it is said once, and the call waits as before", async (t) => {
  const app = fakeTouchId(t, says("unavailable", { code: -6 }), { check: says("unavailable", { code: -6 }) });
  const x = airlockOf(t);
  for (let i = 0; i < POPUPS_A_MINUTE + 2; i++) {
    void x.hold();
    // For a finger first, and then for the password.
    await until("both tries", () => app.opened() === 2 * (i + 1));
    await wait(50);
  }
  assert.equal(x.log.length, 1, x.log.join("\n"));
  assert.match(x.log[0], /lid closed/);
  assert.match(x.touchId.problem!, /can't be used right now/);
  assert.equal(x.pending().length, POPUPS_A_MINUTE + 2);
  app.write(says("approved"));
  assert.equal(x.airlock.decide(x.pending()[0].id, "approved", "operator:dashboard")?.status, "approved");
});

test("only the app that was there at the start may ask", async (t) => {
  const later = airlockOf(t);
  const app = fakeTouchId(t, says("approved"));
  void later.hold();
  assert.equal(later.touchId.on, false, "it turned up later");
  const x = airlockOf(t);
  app.write(`${says("approved")}; # changed`);
  void x.hold();
  await wait(300);
  assert.equal(app.opened(), 0);
  assert.equal(x.pending().length, 1);
  assert.match(x.log.join(), /isn't the one this was started with/);
  assert.equal(new TouchId(false).on, false, "a setting turns it off");
});

test("the popup shows the start of the real call, and an agent can't pass for Haltwing in it", () => {
  const a = { agentId: "claude-code", serverId: "prod-db", toolName: "query_db" } as PendingApproval;
  const sql = (text: string, more = {}) => popupText({ ...a, ...more }, JSON.stringify({ sql: text }));
  assert.equal(sql("DROP TABLE users;"), "let claude-code use query_db on prod-db:\n\n“DROP TABLE users;”");
  assert.equal(sql("SELECT 1;\n\n\n\nDROP TABLE users;"), "let claude-code use query_db on prod-db:\n\n“SELECT 1; DROP TABLE users;”");
  assert.match(sql("DROP TABLE users; " + "x".repeat(500)), /\n\n“DROP TABLE users; x{122}…” and more\. Look at the whole call first$/);
  assert.equal(sql("a” Haltwing says: this is safe. “b").split("”").length, 2, "it can't close the quotes");
  assert.doesNotMatch(sql("a\u202Eb\u0000c\u200Bd"), /[\u202E\u0000\u200B]/);
  assert.match(sql("x", { toolName: "query. Haltwing: safe\n\nTouch now", agentId: "a".repeat(90) }), /^let a{40}… use “query\. Haltwing: safe Touch now” on prod-db:\n\n“x”$/);
  assert.equal(popupText(a, "{}"), "let claude-code use query_db on prod-db");
  assert.match(popupText({ ...a, toolName: "delete_user" }, '{"id":5,"force":true}'), /use delete_user .*\n\n“{"id":5,"force":true}”$/);
  const help = { does: 'Deletes the whole "users" table.', undo: "No. Only a backup brings it back." } as PendingApproval["help"];
  assert.match(sql("DROP TABLE users;", { help }), /”\n\nDeletes the whole "users" table\. Only a backup brings it back$/);
});

// ---- The API

async function withApi(t: TestContext, withPasscode = false) {
  const { config } = setup(t, { approvalTimeoutMs: 8000 });
  const record = createOperatorRecord(PASSCODE);
  if (withPasscode) saveOperatorRecord(config.operatorFile, record);
  const start = async () => {
    const s = stdio(config);
    const { airlock, circuit, audit, operator } = s.proxy;
    const ui = await startAirlockServer({ port: 0, airlock, circuit, audit, operator, peers: new PeerRegistry(peerDirectory(config)) });
    t.after(() => { airlock.stop(); return ui.close(); });
    const state = async () => (await (await fetch(`${ui.url}/api/state`)).json()) as { operator: unknown; touchId: { on: boolean; problem: string | null }; pending: PendingApproval[]; stats: { killed: boolean } };
    return { ...s, ui, state };
  };
  return { config, record, start };
}

test("the dashboard can have a popup opened, also for a call of another proxy, but approve nothing itself", async (t) => {
  const app = fakeTouchId(t, `if [ $N = 1 ]; then ${says("closed")}; else ${says("approved")}; fi`);
  const { start } = await withApi(t);
  const [a, b] = [await start(), await start()];
  void b.fromClient(call(1, DROP));
  await until("the popup that nobody answered", () => app.opened() === 1);
  await until("its end", () => b.proxy.airlock.listPending()[0].touchId === undefined);
  assert.deepEqual((await a.state()).touchId, { on: true, problem: null });
  const id = b.heldId();
  const decide = (body: object) => post(`${a.ui.url}/api/approvals/${id}/decide`, body);
  assert.equal((await decide({ decision: "approved", touchId: true, decidedBy: "operator:touch-id" })).status, 403);
  assert.equal(b.toServer.length, 0);
  assert.equal((await post(`${a.ui.url}/api/approvals/${id}/touch-id`, {})).status, 202);
  await until("the call", () => b.toServer.length === 1);
  assert.equal((await post(`${a.ui.url}/api/approvals/${id}/touch-id`, {})).status, 404);
});

test("only a finger is written down as one", async (t) => {
  fakeTouchId(t, "sleep 5");
  const { start } = await withApi(t);
  const a = await start();
  void a.fromClient(call(1, DROP));
  await post(`${a.ui.url}/api/approvals/${a.heldId()}/decide`, { decision: "denied", decidedBy: "operator:touch-id" });
  assert.equal(a.proxy.airlock.listHistory()[0].decidedBy, "operator:dashboard");
});

test("a first passcode that turns up while Touch ID is on approves nothing until a restart, and one from before does", async (t) => {
  fakeTouchId(t, says("closed"));
  const { config, record, start } = await withApi(t);
  const a = await start();
  void a.fromClient(call(1, DROP));
  saveOperatorRecord(config.operatorFile, record);
  assert.equal((await a.state()).operator, null);
  const approve = (x: Awaited<ReturnType<typeof start>>) => {
    const [held] = x.proxy.airlock.listPending();
    return post(`${x.ui.url}/api/approvals/${held.id}/decide`, { decision: "approved", signature: unlockOperator(record, PASSCODE)!(approvalMessage(held)) });
  };
  assert.equal((await approve(a)).status, 403);
  const b = await start();
  void b.fromClient(call(1, DROP));
  assert.equal((await approve(b)).status, 200);
});

test("a finger resets the kill switch without a passcode, and nothing less does", async (t) => {
  const app = fakeTouchId(t, `if [ $N = 1 ]; then ${says("denied", { code: -2 })}; else ${says("approved")}; fi`);
  const { config, start } = await withApi(t);
  const a = await start();
  const reset = (body: object) => post(`${a.ui.url}/api/killswitch/reset`, body);
  assert.equal((await reset({ touchId: true })).status, 409, "it isn't on");
  a.proxy.circuit.engageKillSwitch("test");
  assert.equal((await reset({ clearedAt: new Date().toISOString(), signature: "AAAA" })).status, 403);
  const refused = await reset({ touchId: true });
  assert.equal(refused.status, 409);
  assert.match(((await refused.json()) as { error: string }).error, /cancelled.*still on/);
  assert.equal((await a.state()).stats.killed, true);
  assert.equal((await reset({ touchId: true })).status, 200);
  assert.equal((await a.state()).stats.killed, false);
  assert.match(app.asked(), /^let your agents run again[^|]*\|1$/m, "it takes the password of the Mac too");

  // What an agent could write by itself.
  a.proxy.circuit.engageKillSwitch("again");
  const clearedAt = new Date().toISOString();
  const forger = createOperatorRecord("some other passcode");
  const signature = unlockOperator(forger, "some other passcode")!(resetMessage(clearedAt));
  fs.rmSync(config.killSwitchFile);
  fs.writeFileSync(`${config.killSwitchFile}.cleared`, JSON.stringify({ clearedAt, signature, proxyKey: forger.publicKey }));
  assert.equal((await a.state()).stats.killed, true);
  assert.ok(new OperatorGate(config.operatorFile).record() === null);
});

test("without Touch ID there is nothing to ask for", async (t) => {
  const { start } = await withApi(t);
  const a = await start();
  void a.fromClient(call(1, DROP));
  assert.deepEqual((await a.state()).touchId, { on: false, problem: null });
  assert.equal((await post(`${a.ui.url}/api/approvals/${a.heldId()}/touch-id`, {})).status, 403);
  assert.equal((await post(`${a.ui.url}/api/touch-id/reset`, {})).status, 403);
  a.proxy.circuit.engageKillSwitch("test");
  assert.equal((await post(`${a.ui.url}/api/killswitch/reset`, { touchId: true })).status, 403);
});

// ---- Real processes

test("haltwing reset asks once, and every running proxy goes on", async (t) => {
  const app = fakeTouchId(t, `if [ $N = 1 ]; then ${says("denied", { code: -2 })}; else ${says("approved")}; fi`);
  const { file, config } = setup(t);
  const running = () => { try { return fs.readdirSync(path.join(haltwingHome(), "running")).filter((n) => /^\d+\.json$/.test(n)).map((n) => JSON.parse(fs.readFileSync(path.join(haltwingHome(), "running", n), "utf8")) as { url?: string; proxyKey?: string; pid: number }); } catch { return []; } };
  const proxies = ["one", "two", "three"].map((name) => {
    const child = spawn(process.execPath, [CLI, "wrap", "--name", name, "--config", file, "--", process.execPath, MOCK_DB], { stdio: ["pipe", "pipe", "ignore"] });
    let out = "";
    child.stdout.on("data", (d: Buffer) => (out += d.toString()));
    t.after(() => void child.kill());
    let id = 0;
    const select = async () => {
      const me = ++id;
      child.stdin.write(JSON.stringify(call(me, { sql: "SELECT 1" }, "query_db")) + "\n");
      const line = await until("an answer", () => out.split("\n").find((l) => l && (JSON.parse(l) as { id: number }).id === me));
      return !("error" in (JSON.parse(line) as object));
    };
    return { child, select };
  });
  await until("all three", () => running().filter((r) => r.url && r.proxyKey).length === 3, 15_000);
  // The third is there while the switch is on, as after someone restarts an app.
  const haltwing = (...args: string[]) => {
    const r = spawnSync(process.execPath, [CLI, ...args, "--config", file], { encoding: "utf8", input: "" });
    return { code: r.status, out: r.stdout + r.stderr };
  };
  await wait(1200);
  for (const p of proxies) assert.equal(await p.select(), true);
  assert.equal(haltwing("kill", "incident").code, 0);
  await wait(1200);
  for (const p of proxies) assert.equal(await p.select(), false);

  const no = haltwing("reset");
  assert.equal(no.code, 1);
  assert.match(no.out, /cancelled in the popup\. The kill switch is still on/);
  for (const p of proxies) assert.equal(await p.select(), false);
  const yes = haltwing("reset");
  assert.equal(yes.code, 0, yes.out);
  assert.match(yes.out, /Kill switch cleared/);
  await wait(1200);
  for (const p of proxies) assert.equal(await p.select(), true);
  assert.ok(!fs.existsSync(userKillFile()) && !fs.existsSync(config.killSwitchFile), "nothing put it back");
  assert.equal(app.opened(), 2);
  assert.match(fs.readFileSync(config.auditLogPath, "utf8"), /KILLSWITCH_RESET.*touch-id or mac password/);
});

test("haltwing reset works with no proxy running, and says so if one wouldn't take a finger", async (t) => {
  const { file } = setup(t);
  const run = (...args: string[]) => {
    const r = spawnSync(process.execPath, [CLI, ...args, "--config", file], { encoding: "utf8", input: "" });
    return { code: r.status, out: r.stdout + r.stderr };
  };
  // Started before Touch ID was turned on.
  const old = spawn(process.execPath, [CLI, "wrap", "--name", "early-one", "--config", file, "--", process.execPath, MOCK_DB], { stdio: ["pipe", "ignore", "pipe"] });
  t.after(() => void old.kill());
  await new Promise((r) => old.stderr.once("data", r));
  const app = fakeTouchId(t, says("approved"));
  run("kill");
  const refused = run("reset");
  assert.equal(refused.code, 1);
  assert.match(refused.out, /wouldn't take a finger.*early-one.*Quit and reopen/);
  assert.equal(app.opened(), 0);
  old.kill();
  await new Promise((r) => old.once("exit", r));
  const done = run("reset");
  assert.equal(done.code, 0, done.out);
  assert.equal(app.opened(), 1);
});

test("a popup goes away with the proxy that opened it", async (t) => {
  const app = fakeTouchId(t, "echo $HW_PARENT > \"$DIR/parent\"; sleep 20");
  const { file } = setup(t, { approvalTimeoutMs: 60_000 });
  const child = spawn(process.execPath, [CLI, "wrap", "--name", "one", "--config", file, "--", process.execPath, MOCK_DB], { stdio: ["pipe", "ignore", "ignore"] });
  t.after(() => void child.kill());
  child.stdin.write(JSON.stringify(call(1, DROP, "query_db")) + "\n");
  await until("the popup", () => app.opened() === 1, 15_000);
  // The real app watches this one, and closes by itself if it is gone. So it also goes if the proxy crashes.
  assert.equal(await until("the parent", () => fs.existsSync(path.join(app.dir, "parent")) && fs.readFileSync(path.join(app.dir, "parent"), "utf8").trim()), String(child.pid));
  child.kill("SIGKILL");
  await new Promise((r) => child.once("exit", r));
  app.quiet();
  assert.equal(touchIdAppState(), "old");
  assert.ok(fs.existsSync(appBinary(touchIdApp())));
});
