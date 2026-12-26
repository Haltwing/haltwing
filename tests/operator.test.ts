// Who may approve a call or lift the kill switch, and how proxies share one Airlock.
import "./home.js";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test, { type TestContext } from "node:test";
import { DEFAULT_CONFIG } from "../src/config.js";
import { startAirlockServer } from "../src/proxy/airlock-ui.js";
import { McpStdioProxy } from "../src/proxy/mcp-stdio.js";
import { peerDirectory, PeerRegistry } from "../src/proxy/peers.js";
import { CircuitBreakerShield } from "../src/shields/circuit-breaker.js";
import {
  approvalMessage, createOperatorRecord, OperatorGate, resetMessage, saveOperatorRecord, unlockOperator,
} from "../src/shields/operator.js";
import type { HaltwingConfig, PendingApproval } from "../src/types.js";

const PASSCODE = "correct horse battery";
const RECORD = createOperatorRecord(PASSCODE);
const sign = unlockOperator(RECORD, PASSCODE)!;
const DROP = { jsonrpc: "2.0" as const, id: 1, method: "tools/call", params: { name: "query_db", arguments: { sql: "DROP TABLE users;" } } };

function configIn(t: TestContext, withPasscode = true): HaltwingConfig {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "haltwing-op-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const operatorFile = path.join(dir, "operator.json");
  if (withPasscode) saveOperatorRecord(operatorFile, RECORD);
  return {
    ...structuredClone(DEFAULT_CONFIG),
    lockfilePath: path.join(dir, "lock.json"),
    auditLogPath: path.join(dir, "audit.jsonl"),
    killSwitchFile: path.join(dir, "KILLSWITCH"),
    operatorFile,
    approvalTimeoutMs: 5000,
  };
}

async function start(t: TestContext, config: HaltwingConfig, serverId = "pg", port = 0) {
  const proxy = new McpStdioProxy({ serverId, command: "x", args: [], config, enableAirlockUi: false, onLog: () => {} });
  const ui = await startAirlockServer({
    port, airlock: proxy.airlock, circuit: proxy.circuit, audit: proxy.audit, operator: proxy.operator, serverId,
    peers: new PeerRegistry(peerDirectory(config)),
  });
  let closed = false;
  const close = async () => { if (!closed) { closed = true; await ui.close(); } };
  t.after(close);
  const post = (route: string, body: unknown) =>
    fetch(ui.url + route, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const state = async () => (await (await fetch(`${ui.url}/api/state`)).json()) as {
    pending: PendingApproval[]; stats: { killed: boolean }; operator: unknown; audit: Array<{ event: string }>;
  };
  let forwarded = 0;
  const hold = () => {
    const done = proxy.handleClientMessage(DROP, () => { forwarded++; }, () => {});
    return { done, forwarded: () => forwarded };
  };
  return { proxy, ui, post, state, hold, close };
}

test("a held call can't be approved without the operator's signature", async (t) => {
  const a = await start(t, configIn(t));
  const call = a.hold();
  const [held] = (await a.state()).pending;
  const decide = (signature?: unknown) => a.post(`/api/approvals/${held.id}/decide`, { decision: "approved", decidedBy: "operator:web", signature });
  const stranger = unlockOperator(createOperatorRecord("some other passcode"), "some other passcode")!;

  for (const bad of [undefined, 7, "", "AAAA", stranger(approvalMessage(held)), sign(approvalMessage({ ...held, redactedArgs: "SELECT 1" })), sign(approvalMessage({ ...held, id: "apr_other" }))]) {
    assert.equal((await decide(bad)).status, 401, String(bad));
  }
  assert.equal(call.forwarded(), 0);
  assert.equal(a.proxy.airlock.listPending().length, 1, "still waiting for the real operator");
  assert.equal((await decide(sign(approvalMessage(held)))).status, 200);
  await call.done;
  assert.equal(call.forwarded(), 1);
});

test("without a passcode nothing can be approved, but denying and stopping always work", async (t) => {
  const config = configIn(t, false);
  const a = await start(t, config);
  const call = a.hold();
  const [held] = (await a.state()).pending;
  assert.equal((await a.state()).operator, null);
  const refused = await a.post(`/api/approvals/${held.id}/decide`, { decision: "approved", signature: sign(approvalMessage(held)) });
  assert.equal(refused.status, 403);
  assert.match(((await refused.json()) as { error: string }).error, /haltwing passcode/);
  assert.equal((await a.post(`/api/approvals/${held.id}/decide`, { decision: "denied" })).status, 200);
  await call.done;
  assert.equal(call.forwarded(), 0);
  assert.equal((await a.post("/api/killswitch/engage", { reason: "x" })).status, 200);

  saveOperatorRecord(config.operatorFile, RECORD);
  assert.notEqual((await a.state()).operator, null, "a passcode set later is picked up without a restart");
  const clearedAt = new Date().toISOString();
  assert.equal((await a.post("/api/killswitch/reset", { clearedAt, signature: sign(resetMessage(clearedAt)) })).status, 200);
});

test("a running proxy keeps its operator when the file is swapped", (t) => {
  const config = configIn(t);
  const gate = new OperatorGate(config.operatorFile);
  const attacker = createOperatorRecord("attacker passcode");
  saveOperatorRecord(config.operatorFile, attacker);
  assert.equal(gate.verify("m", unlockOperator(attacker, "attacker passcode")!("m")), false);
  assert.equal(gate.verify("m", sign("m")), true);
  fs.writeFileSync(config.operatorFile, "{damaged");
  assert.equal(new OperatorGate(config.operatorFile).verify("m", sign("m")), false, "a damaged file refuses everyone");
});

test("the kill switch can't be reset without a signature, or with one from before the kill", async (t) => {
  const a = await start(t, configIn(t));
  const old = new Date(Date.now() - 60_000).toISOString();
  const ahead = new Date(Date.now() + 3_600_000).toISOString();
  a.proxy.circuit.engageKillSwitch("incident");
  const reset = (clearedAt: unknown, signature?: string) => a.post("/api/killswitch/reset", { clearedAt, signature });
  assert.equal((await reset(undefined)).status, 401);
  assert.equal((await reset(new Date().toISOString())).status, 401);
  assert.equal((await reset(old, sign(resetMessage(old)))).status, 401);
  assert.equal((await reset(ahead, sign(resetMessage(ahead)))).status, 401);
  assert.equal((await a.state()).stats.killed, true);
  const now = new Date().toISOString();
  assert.equal((await reset(now, sign(resetMessage(now)))).status, 200);
  const after = await a.state();
  assert.equal(after.stats.killed, false);
  assert.ok(after.audit.some((e) => e.event === "KILLSWITCH_RESET"));
});

test("deleting the kill switch file doesn't restart a running proxy, but a signed reset elsewhere does", (t) => {
  const config = configIn(t);
  const make = () => new CircuitBreakerShield(config.circuitBreaker, config.killSwitchFile, new OperatorGate(config.operatorFile));
  const running = make();
  running.engageKillSwitch("incident");
  fs.rmSync(config.killSwitchFile);
  assert.equal(running.isKillSwitchEngaged(), true);
  assert.equal(fs.existsSync(config.killSwitchFile), true, "the file is put back for the other proxies");
  fs.writeFileSync(`${config.killSwitchFile}.cleared`, JSON.stringify({ clearedAt: new Date().toISOString(), signature: "forged" }));
  fs.rmSync(config.killSwitchFile);
  assert.equal(running.isKillSwitchEngaged(), true);

  const clearedAt = new Date().toISOString();
  assert.equal(make().resetKillSwitch({ clearedAt, signature: "forged" }), false);
  assert.equal(make().resetKillSwitch({ clearedAt, signature: sign(resetMessage(clearedAt)) }), true);
  assert.equal(running.isKillSwitchEngaged(), false);
});

test("passcodes: short ones are refused, wrong ones don't unlock, and the file holds no secret", () => {
  assert.throws(() => createOperatorRecord("short"), /12 characters/);
  assert.equal(unlockOperator(RECORD, "wrong passcode!!"), null);
  assert.deepEqual(Object.keys(RECORD).sort(), ["iterations", "publicKey", "salt", "version"]);
  assert.ok(!JSON.stringify(RECORD).includes(PASSCODE));
});

test("one Airlock shows and settles calls held by every proxy on the same config", async (t) => {
  const config = configIn(t);
  const a = await start(t, config, "one");
  const b = await start(t, config, "two");
  const call = b.hold();
  const { pending } = await a.state();
  assert.deepEqual(pending.map((p) => p.serverId), ["two"]);
  assert.equal((await a.post(`/api/approvals/${pending[0].id}/decide`, { decision: "approved" })).status, 401);
  const ok = await a.post(`/api/approvals/${pending[0].id}/decide`, { decision: "approved", signature: sign(approvalMessage(pending[0])) });
  assert.equal(ok.status, 200);
  await call.done;
  assert.equal(call.forwarded(), 1);
  assert.equal((await a.post("/api/approvals/apr_nope/decide", { decision: "denied" })).status, 404);
  await b.close();
  assert.equal(fs.readdirSync(peerDirectory(config)).length, 1, "a proxy that stops leaves the list");
});

test("a proxy takes over the usual port when the one that had it exits", async (t) => {
  const probe = http.createServer().listen(0, "127.0.0.1");
  await new Promise((r) => probe.once("listening", r));
  const { port } = probe.address() as { port: number };
  await new Promise((r) => probe.close(r));
  const config = configIn(t);
  const first = await start(t, config, "one", port);
  const second = await start(t, config, "two", port);
  assert.notEqual(second.ui.url, first.ui.url);
  await first.close();
  const deadline = Date.now() + 6000;
  let status = 0;
  while (status !== 200 && Date.now() < deadline) {
    status = await fetch(`http://127.0.0.1:${port}/api/state`).then((r) => r.status, () => 0);
    await new Promise((r) => setTimeout(r, 50));
  }
  assert.equal(status, 200);
});
