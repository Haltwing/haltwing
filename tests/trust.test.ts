// Being asked less often: an hour without questions, and more messages to the same people.
import "./home.js";
import assert from "node:assert/strict";
import fs from "node:fs";
import test, { type TestContext } from "node:test";
import { startAirlockServer } from "../src/proxy/airlock-ui.js";
import { peerDirectory, PeerRegistry } from "../src/proxy/peers.js";
import { PASS_MS, SAME_PEOPLE_MS, Trust } from "../src/shields/trust.js";
import { TouchId } from "../src/shields/touch-id.js";
import type { HaltwingConfig, PolicyRule } from "../src/types.js";
import { fakeTouchId, says } from "./fake-touch-id.js";
import { call, DROP, post, setup, stdio, until } from "./helpers.js";

const rule = (id: string, more: Partial<PolicyRule> = {}): PolicyRule => ({ id, action: "require_approval", description: id, toolPattern: ".*", severity: "high", ...more });
const DELETE_ALL = { sql: "TRUNCATE TABLE orders;" };
const events = (config: HaltwingConfig) => fs.readFileSync(config.auditLogPath, "utf8").trim().split("\n").map((l) => JSON.parse(l) as { event: string; details: Record<string, unknown> });

function proxy(t: TestContext, overrides: Partial<HaltwingConfig> = {}) {
  const { config } = setup(t, overrides);
  const s = stdio(config);
  t.after(() => s.proxy.airlock.stop());
  return { ...s, config };
}

/** The second popup is answered with "Don't ask for 1 hour", and the one after that with a finger. */
const PASS = `case $N in 1) ${says("approved")};; 2) ${says("open", { code: -3 })};; 3) ${says("approved")};; *) ${says("denied", { code: -2 })};; esac`;

test("after a second question a person can turn off asking for an hour, and money still asks", async (t) => {
  const app = fakeTouchId(t, PASS);
  const s = proxy(t);
  await s.fromClient(call(1, DROP));
  await s.fromClient(call(2, DELETE_ALL));
  assert.equal(s.toServer.length, 2);
  const [first, second, third] = app.asked().split(/\|1?\n/);
  assert.match(first, /DROP TABLE users/);
  assert.doesNotMatch(first + second, /1 hour/);
  assert.match(third, /stop asking about s for 1 hour/);
  for (let i = 3; i < 8; i++) await s.fromClient(call(i, { sql: `DROP TABLE t${i};` }));
  assert.equal(s.toServer.length, 7);
  assert.equal(app.opened(), 3, "no more popups");
  app.quiet();
  await s.fromClient(call(9, { amount: 1 }, "create_refund"));
  assert.equal(s.toServer.length, 7);
  assert.equal(app.opened(), 4, "money asked");
  await s.fromClient(call(10, { path: "/app/.env" }, "read_file"));
  await s.fromClient(call(11, { command: "rm -rf ~/" }, "run_command"));
  assert.equal(s.toServer.length, 7, "what is always blocked stays blocked");
  const log = events(s.config);
  assert.equal(log.filter((e) => e.event === "ASKING_PAUSED").length, 1);
  assert.equal(log.filter((e) => e.event === "TOOL_ALLOWED" && /hour/.test(String(e.details.notAsked)) && /DROP/.test(String(e.details.redactedArgs))).length, 5);
  assert.deepEqual(log.filter((e) => e.event === "APPROVAL_DECIDED").map((e) => e.details.decidedBy), ["operator:touch-id", "operator:pass", "operator:touch-id"]);
});

test("the button alone turns nothing off: without a finger the call asks again", async (t) => {
  for (const answer of [says("denied", { code: -2 }), says("closed"), "exit 1"]) {
    const app = fakeTouchId(t, `case $N in 1) ${says("approved")};; 2) ${says("open", { code: -3 })};; 3) ${answer};; *) ${says("denied", { code: -2 })};; esac`);
    const s = proxy(t, { approvalTimeoutMs: 6000 });
    await s.fromClient(call(1, DROP));
    const second = s.fromClient(call(2, DELETE_ALL));
    await until("the third popup", () => app.opened() === 3);
    // Three in a minute is the limit for popups that open by themselves.
    app.quiet();
    await second;
    assert.equal(s.toServer.length, 1, answer);
    assert.equal(s.proxy.airlock.trust.passUntil(), null);
    s.proxy.airlock.stop();
  }
});

test("a call that is too long for the popup never comes with the button", async (t) => {
  const app = fakeTouchId(t, `case $N in 1) ${says("approved")};; *) ${says("open", { code: -3 })};; esac`);
  const s = proxy(t, { approvalTimeoutMs: 1500 });
  s.proxy.airlock.touchId["openPage" as never] = (() => {}) as never;
  await s.fromClient(call(1, DROP));
  await s.fromClient(call(2, { sql: `DROP TABLE a; ${"SELECT 1; ".repeat(40)}` }));
  assert.equal(app.opened(), 2);
  assert.doesNotMatch(app.asked(), /1 hour/);
  assert.equal(s.toServer.length, 1);
});

test("a kill switch that was on ends the hour, and nothing goes through while it is on", async (t) => {
  const s = proxy(t, { approvalTimeoutMs: 200 });
  s.proxy.airlock.trust.givePass();
  await s.fromClient(call(1, DROP));
  assert.equal(s.toServer.length, 1);
  s.proxy.circuit.engageKillSwitch("test");
  await s.fromClient(call(2, DROP));
  assert.equal(s.toServer.length, 1);
  s.proxy.circuit.onReset();
  assert.equal(s.proxy.airlock.trust.passUntil(), null);
});

test("the hour is over after an hour, and when the clock is set back", () => {
  const trust = new Trust();
  const now = 1_000_000_000_000;
  const sql = [rule("block-destructive-sql")];
  trust.givePass(now);
  assert.ok(trust.covers("q", {}, sql, now + PASS_MS - 1));
  assert.equal(trust.covers("q", {}, sql, now + PASS_MS), null);
  assert.equal(trust.covers("q", {}, sql, now - 1), null);
  for (const rules of [[rule("approve-money-movement")], [rule("approve-graphql-money")], [sql[0], rule("approve-money-movement")], [rule("x", { fromTeam: true })], [rule("x", { action: "deny" })], []]) {
    assert.equal(trust.covers("q", {}, rules, now + 1), null, JSON.stringify(rules));
  }
});

test("one yes covers more messages to the same people, and nobody else", () => {
  const trust = new Trust();
  const now = 1_000_000_000_000;
  const mail = [rule("approve-bulk-outbound")];
  const first = { to: "ann@example.com", subject: "Hi", body: "One" };
  trust.remember("send_email", first, mail, now);
  const covered = (args: unknown, tool = "send_email", rules = mail, at = now + 1000) => trust.covers(tool, args, rules, at) !== null;
  assert.ok(covered({ subject: "Re", to: "ann@example.com", body: "Two" }));
  assert.ok(!covered({ ...first, to: "bob@example.com" }));
  assert.ok(!covered({ ...first, to: ["ann@example.com", "bob@example.com"] }));
  assert.ok(!covered({ ...first, bcc: "bob@example.com" }));
  assert.ok(!covered({ ...first, attachments: [{ path: "/keys" }] }));
  assert.ok(!covered(first, "send_sms"));
  assert.ok(!covered(first, "send_email", [...mail, rule("approve-env-mention")]));
  assert.ok(!covered(first, "send_email", mail, now + SAME_PEOPLE_MS));
  // The same for the other rule for messages, such as Gmail's send_message. A draft by its id can say anything to anyone.
  const gmail = [rule("approve-message-to-people")];
  trust.remember("send_message", { to: ["ann@example.com"], body: "One" }, gmail, now);
  assert.ok(covered({ to: ["ann@example.com"], body: "Two", subject: "Re" }, "send_message", gmail));
  assert.ok(!covered({ to: ["ann@example.com"], body: "Two", draftId: "r-1" }, "send_message", gmail));
  assert.ok(!covered({ to: ["bob@example.com"], body: "Two" }, "send_message", gmail));
  trust.remember("reply", { messageId: "1", body: "One" }, gmail, now);
  assert.ok(!covered({ messageId: "1", body: "Two" }, "reply", gmail));
  // Nobody is named, or it goes to many.
  for (const [tool, args] of [["send_email", { list: "all", body: "x" }], ["send_email", { to: "", body: "x" }], ["send_bulk_email", first], ["broadcast", first]] as const) {
    trust.remember(tool, args, mail, now);
    assert.ok(!covered(args, tool), tool);
  }
  trust.remember("query_db", DROP, [rule("block-destructive-sql")], now);
  assert.ok(!covered(DROP, "query_db", [rule("block-destructive-sql")]), "a yes to one DROP TABLE is for that one");
});

test("the second email to the same person goes through a whole proxy without a popup", async (t) => {
  const app = fakeTouchId(t, `if [ $N = 1 ]; then ${says("approved")}; else ${says("denied", { code: -2 })}; fi`);
  const s = proxy(t);
  await s.fromClient(call(1, { to: "ann@example.com", body: "One" }, "send_email"));
  await s.fromClient(call(2, { to: "ann@example.com", body: "Two" }, "send_email"));
  assert.equal(s.toServer.length, 2);
  assert.equal(app.opened(), 1);
  await s.fromClient(call(3, { to: "bob@example.com", body: "Two" }, "send_email"));
  assert.equal(s.toServer.length, 2);
});

test("without a finger the popup asks for the password of the Mac, and the log says so", async (t) => {
  const app = fakeTouchId(t, `if [ -n "$HW_PASSWORD_TOO" ]; then ${says("approved")}; else ${says("unavailable", { code: -6 })}; fi`, {
    check: `if [ -n "$HW_PASSWORD_TOO" ]; then ${says("available")}; else ${says("unavailable", { code: -6 })}; fi`,
  });
  const s = proxy(t);
  await s.fromClient(call(1, DROP));
  assert.equal(s.toServer.length, 1);
  assert.equal(app.opened(), 2);
  assert.equal(s.proxy.airlock.touchId.problem, null);
  assert.ok(events(s.config).some((e) => e.details.decidedBy === "operator:mac-password"));
  const touchId = new TouchId(true);
  touchId.check();
  await new Promise((r) => setTimeout(r, 400));
  assert.equal(touchId.problem, null);
});

test("the dashboard says which servers don't ask, also those of another proxy, and makes them ask again", async (t) => {
  const { config } = setup(t);
  const start = async (serverId: string) => {
    const s = stdio(config);
    const { airlock, circuit, audit, operator } = s.proxy;
    const ui = await startAirlockServer({ port: 0, airlock, circuit, audit, operator, serverId, peers: new PeerRegistry(peerDirectory(config)) });
    t.after(async () => { airlock.stop(); await ui.close(); });
    return { airlock, url: ui.url };
  };
  const [a, b] = [await start("a"), await start("b")];
  const passes = async () => ((await (await fetch(`${a.url}/api/state`)).json()) as { passes: Array<{ serverId: string }> }).passes.map((p) => p.serverId);
  assert.deepEqual(await passes(), []);
  b.airlock.trust.givePass();
  assert.deepEqual(await passes(), ["b"]);
  assert.equal((await post(`${a.url}/api/asking/resume`, {})).status, 200);
  assert.equal(b.airlock.trust.passUntil(), null);
  assert.deepEqual(await passes(), []);
  // Nothing in the API turns asking off.
  assert.equal((await post(`${a.url}/api/asking/pause`, {})).status, 404);
  assert.ok(events(config).some((e) => e.event === "ASKING_RESUMED"));
});
