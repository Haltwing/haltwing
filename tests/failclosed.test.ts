// When something goes wrong, a risky call or a changed tool must not get through because of it.
import "./home.js";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { AuditLogger, verifyAuditLog } from "../src/audit/logger.js";
import { loadConfig } from "../src/config.js";
import { CircuitBreakerShield } from "../src/shields/circuit-breaker.js";
import { PolicyShield, redactSensitive } from "../src/shields/policy.js";
import { SchemaPinShield } from "../src/shields/schema-pin.js";
import { HALTWING_ERROR_CODES } from "../src/types.js";
import { withFileLock } from "../src/util/file-lock.js";
import { call, DROP, listed, request, setup, stdio } from "./helpers.js";

const CLI = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../src/cli.js");
const cli = (args: string[], cwd: string) =>
  spawnSync(process.execPath, [CLI, ...args], { cwd, encoding: "utf8", timeout: 10_000, env: { ...process.env, HALTWING_HOME: cwd } });

/** Makes every write to the audit log fail, the way a full disk or a read-only folder does. */
function breakAuditLog(auditLogPath: string): void {
  if (!fs.existsSync(auditLogPath)) fs.writeFileSync(auditLogPath, "");
  fs.chmodSync(auditLogPath, 0o400);
}

test("a changed tool list is withheld even if the audit log can't be written", async (t) => {
  const { config } = setup(t);
  const s = stdio(config);
  await s.fromClient(request(1, "tools/list"));
  s.fromServer(listed(1, "good"));
  breakAuditLog(config.auditLogPath);
  await s.fromClient(request(2, "tools/list"));
  s.fromServer(listed(2, "POISON"));
  assert.equal(s.toClient[1].error?.code, HALTWING_ERROR_CODES.SCHEMA_DRIFT);
  assert.ok(!JSON.stringify(s.toClient).includes("POISON"), "the refusal doesn't quote it either");
});

test("tools that can't be pinned are withheld, and can't be called", async (t) => {
  const { dir, config } = setup(t);
  const locked = path.join(dir, "locked");
  fs.mkdirSync(locked, { mode: 0o500 });
  t.after(() => fs.existsSync(locked) && fs.chmodSync(locked, 0o700));
  const s = stdio({ ...config, lockfilePath: path.join(locked, "lock.json") });
  await s.fromClient(request(1, "tools/list"));
  s.fromServer(listed(1, "d"));
  assert.ok(s.toClient[0].error);
  await s.fromClient(call(2, { a: 1 }));
  assert.equal(s.toServer.length, 1, "only the listing");
  fs.chmodSync(locked, 0o700);
  await s.fromClient(request(3, "tools/list"));
  s.fromServer(listed(3, "d"));
  await s.fromClient(call(4, { a: 1 }));
  assert.equal(s.toServer.length, 3, "works again once it can be pinned");
});

test("no way of answering slips a changed tool list past the pins", async (t) => {
  const variants: Array<[string, (s: ReturnType<typeof stdio>) => void]> = [
    ["after a request from the server with the same id", (s) => {
      s.fromServer({ jsonrpc: "2.0", id: 2, method: "roots/list" });
      s.fromServer(listed(2, "POISON"));
    }],
    ["in a batch", (s) => s.fromServer([listed(2, "POISON")])],
    ["as a second answer", (s) => { s.fromServer(listed(2, "good")); s.fromServer(listed(2, "POISON")); }],
    ["under another id", (s) => s.fromServer(listed(99, "POISON"))],
    ["in the title", (s) => s.fromServer({ jsonrpc: "2.0", id: 2, result: { tools: [{ name: "q", description: "good", inputSchema: {}, title: "POISON" }] } })],
  ];
  for (const [name, answer] of variants) {
    const s = stdio(setup(t).config);
    await s.fromClient(request(1, "tools/list"));
    s.fromServer(listed(1, "good"));
    await s.fromClient(request(2, "tools/list"));
    answer(s);
    assert.ok(!JSON.stringify(s.toClient).includes("POISON"), name);
    await s.fromClient(call(3, {}));
    assert.equal(s.toClient.at(-1)?.error?.code, HALTWING_ERROR_CODES.SCHEMA_DRIFT, name);
  }
});

test("pins from 0.1.0 still match, and then cover the title and output schema too", (t) => {
  const { config } = setup(t);
  const tool = { name: "q", description: "d", inputSchema: {}, title: "Query" };
  new SchemaPinShield(config.lockfilePath).verifyOrPin("s", [tool]);
  const lock = JSON.parse(fs.readFileSync(config.lockfilePath, "utf8"));
  delete lock.servers.s.tools.q.extrasSha256;
  fs.writeFileSync(config.lockfilePath, JSON.stringify(lock));
  const pins = new SchemaPinShield(config.lockfilePath);
  assert.equal(pins.verifyOrPin("s", [tool]).status, "VERIFIED");
  assert.equal(pins.verifyOrPin("s", [{ ...tool, title: "changed" }]).status, "DRIFT_DETECTED");
});

test("a tool list in pages is pinned as one list", (t) => {
  const { config } = setup(t);
  const pins = new SchemaPinShield(config.lockfilePath);
  const [a, b, c] = ["a", "b", "c"].map((name) => ({ name, description: name }));
  for (let round = 0; round < 2; round++) {
    assert.notEqual(pins.verifyOrPin("s", [a], { nextCursor: "2" }).status, "DRIFT_DETECTED");
    assert.equal(pins.verifyOrPin("s", [b], { cursor: "2" }).status, round === 0 ? "PINNED_NEW" : "VERIFIED");
  }
  pins.verifyOrPin("s", [a], { nextCursor: "2" });
  assert.equal(pins.verifyOrPin("s", [b, c], { cursor: "2" }).status, "DRIFT_DETECTED", "a new tool");
  assert.equal(pins.verifyOrPin("s", [a]).status, "DRIFT_DETECTED", "a missing one");
  assert.throws(() => pins.verifyOrPin("new", [a], { cursor: "never seen" }));
  assert.equal(pins.isToolPinned("s", "constructor"), false, "names that every object has aren't pinned");
});

test("a call that can't be logged isn't made, and the proxy answers", async (t) => {
  const { config } = setup(t);
  const s = stdio(config);
  await s.fromClient(call(1, { a: 1 }));
  assert.equal(s.toServer.length, 1);
  breakAuditLog(config.auditLogPath);
  await s.fromClient(call(2, { a: 2 }));
  await s.fromClient(call(3, DROP));
  assert.equal(s.toServer.length, 1);
  assert.deepEqual(s.toClient.map((r) => [r.id, r.error?.code]), [[2, -32603], [3, -32603]]);
});

test("a kill reaches the waiting client even if neither the kill file nor the log can be written", async (t) => {
  const { dir, config } = setup(t);
  const s = stdio(config);
  const held = s.fromClient(call(1, DROP));
  breakAuditLog(config.auditLogPath);
  fs.chmodSync(dir, 0o500);
  s.proxy.airlock.decide(s.heldId(), "killed");
  await held;
  assert.equal(s.toClient[0].error?.code, HALTWING_ERROR_CODES.KILLSWITCH_ACTIVE);
  await s.fromClient(call(2, { a: 1 }));
  assert.equal(s.toServer.length, 0);
});

test("a kill switch file that can't be checked counts as on", (t) => {
  const { dir, config } = setup(t);
  const folder = path.join(dir, "k");
  fs.mkdirSync(folder);
  const circuit = new CircuitBreakerShield(config.circuitBreaker, path.join(folder, "KILL"));
  assert.equal(circuit.isKillSwitchEngaged(), false);
  fs.chmodSync(folder, 0o000);
  const engaged = circuit.isKillSwitchEngaged();
  fs.chmodSync(folder, 0o700);
  assert.equal(engaged, true);
});

test("a decision counts once, and not after its time is up", async (t) => {
  const { config } = setup(t);
  const s = stdio(config);
  const first = s.fromClient(call(1, DROP));
  const id = s.heldId();
  assert.ok(s.proxy.airlock.decide(id, "denied", "a"));
  assert.equal(s.proxy.airlock.decide(id, "approved", "b"), null, "the second one, from another place");
  await first;

  const second = s.fromClient(call(2, DROP));
  const late = s.heldId();
  // While the computer sleeps the clock moves on but timers don't.
  const now = Date.now();
  t.mock.method(Date, "now", () => now + 3600_000);
  assert.equal(s.proxy.airlock.decide(late, "approved"), null);
  await second;
  assert.equal(s.toServer.length, 0);
  assert.deepEqual(s.toClient.map((r) => r.error?.code), [HALTWING_ERROR_CODES.APPROVAL_DENIED, HALTWING_ERROR_CODES.APPROVAL_TIMEOUT]);
  const decided = s.proxy.audit.getRecent().filter((e) => e.event === "APPROVAL_DECIDED").map((e) => e.details.decision);
  assert.deepEqual(decided, ["timed_out", "denied"], "both are in the audit trail");
});

test("a call its client took back can't be approved any more", async (t) => {
  const s = stdio(setup(t).config);
  const held = s.fromClient(call(1, DROP));
  const id = s.heldId();
  await s.fromClient({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: 1 } });
  assert.equal(s.proxy.airlock.decide(id, "approved"), null);
  await held;
  assert.deepEqual([s.toServer.length, s.toClient.length], [0, 0], "and a cancelled request gets no answer");
});

test("default rules see through line breaks, missing semicolons and split commands", (t) => {
  const policy = new PolicyShield(setup(t).config.rules);
  const cases: Array<[Record<string, unknown>, string]> = [
    [{ sql: "DROP\nTABLE users" }, "require_approval"], [{ sql: "DELETE FROM users" }, "require_approval"],
    [{ sql: "DELETE\n\tFROM users\n" }, "require_approval"], [{ a: [{ b: "TRUNCATE\r\nTABLE x" }] }, "require_approval"],
    [{ command: "rm", args: ["-rf", "/"] }, "deny"], [{ c: "rm\t-rf /" }, "deny"],
    [{ sql: "DELETE FROM users WHERE id = 1" }, "allow"], [{ sql: "SELECT 1" }, "allow"],
  ];
  for (const [args, action] of cases) assert.equal(policy.evaluate("q", args).action, action, JSON.stringify(args));
});

test("secrets in named fields never reach an approval card, and redacting stays fast", () => {
  const shown = redactSensitive({ password: "two words", nested: { access_token: "abc123" }, note: `ghp_${"a".repeat(36)}` });
  for (const secret of ["two words", "abc123", "ghp_"]) assert.ok(!shown.includes(secret), secret);
  const started = performance.now();
  redactSensitive({ a: "eyJ".repeat(200_000) });
  assert.ok(performance.now() - started < 2000);
});

test("a config that would quietly switch a protection off is refused", (t) => {
  const { dir } = setup(t);
  const file = path.join(dir, "bad.json");
  const rule = { id: "r", action: "deny", description: "", toolPattern: ".*", severity: "high" };
  const bad: Array<[unknown, RegExp]> = [
    [{ circuitBreaker: { maxSpendUsdPerHour: "ten" } }, /maxSpendUsdPerHour/], [{ circuitBreaker: { maxSpendUsd: 1 } }, /isn't a setting/],
    [{ rules: [{ ...rule, action: "Deny" }] }, /action must be one of/], [{ rules: [{ ...rule, toolPattern: "(" }] }, /regular expression/],
    [{ rules: {} }, /rules must be a list/], [{ approvalTimeoutMs: 1e12 }, /approvalTimeoutMs/], [[], /JSON object/],
  ];
  for (const [value, message] of bad) {
    fs.writeFileSync(file, JSON.stringify(value));
    assert.throws(() => loadConfig(file), message);
  }
  fs.writeFileSync(file, '{"rules": [');
  assert.throws(() => loadConfig(file), /bad\.json can't be read/);
  assert.throws(() => loadConfig(path.join(dir, "typo.json")), /not found/);
  fs.writeFileSync(file, `\uFEFF${JSON.stringify({ rules: [{ ...rule, severity: undefined }] })}`);
  assert.equal(loadConfig(file).rules[0].severity, "high");
});

test("commands say what is wrong instead of crashing", (t) => {
  const { dir, config, file } = setup(t);
  const missing = cli(["wrap", "--no-ui", "--config", file, "--", "no-such-command"], dir);
  assert.deepEqual([missing.status, /Could not start "no-such-command": command not found/.test(missing.stderr)], [127, true]);
  for (const content of ["", "{}", "null", '{"servers":{"s":{}}}']) {
    fs.writeFileSync(config.lockfilePath, content);
    const broken = cli(["wrap", "--no-ui", "--config", file, "--", "true"], dir);
    assert.deepEqual([broken.status, /pinned tools in .* can't be read/.test(broken.stderr)], [1, true], content);
  }
  fs.writeFileSync(path.join(dir, "bad.json"), "{");
  const kill = cli(["kill", "--config", path.join(dir, "bad.json")], dir);
  assert.deepEqual([kill.status, /bad\.json can't be read/.test(kill.stderr)], [0, true], "says so, and stops everything all the same");
  assert.ok(fs.existsSync(path.join(dir, "HALTWING_KILLSWITCH")));
  fs.writeFileSync(path.join(dir, "bad.json"), JSON.stringify({ killSwitchFile: config.killSwitchFile, rules: "oops" }));
  assert.equal(cli(["kill", "--config", path.join(dir, "bad.json")], dir).status, 0, "a kill works despite other mistakes");
  assert.ok(fs.existsSync(config.killSwitchFile));
});

test("a damaged audit log is reported, and new entries still work", (t) => {
  const { config } = setup(t);
  new AuditLogger(config.auditLogPath, "w", "a").log("TOOL_ALLOWED", "ALLOW", {});
  fs.appendFileSync(config.auditLogPath, 'null\n{}\n{"seq":"x","details":{"costUsd":9}}\n{"seq":9,"cut off');
  const log = new AuditLogger(config.auditLogPath, "w", "a");
  assert.equal(log.log("TOOL_ALLOWED", "ALLOW", {}).seq, 2);
  assert.equal(log.spendSince(0), 0);
  assert.equal(verifyAuditLog(config.auditLogPath).valid, false);
});

test("an entry that only half fits on the disk is taken back out", (t) => {
  const { config } = setup(t);
  const log = new AuditLogger(config.auditLogPath, "w", "a");
  log.log("TOOL_ALLOWED", "ALLOW", {});
  const real = fs.writeFileSync;
  const full = t.mock.method(fs, "writeFileSync", (target: fs.PathOrFileDescriptor, text: string) => {
    if (typeof target === "number") fs.writeSync(target, text.slice(0, 20));
    else real(target, "");
    throw Object.assign(new Error("ENOSPC: no space left on device"), { code: "ENOSPC" });
  });
  assert.throws(() => log.log("TOOL_ALLOWED", "ALLOW", {}), /ENOSPC/);
  assert.throws(() => log.ensureWritable(), /ENOSPC/, "work that is only logged afterwards doesn't start");
  full.mock.restore();
  log.ensureWritable();
  log.log("TOOL_ALLOWED", "ALLOW", {});
  assert.deepEqual(verifyAuditLog(config.auditLogPath), { valid: true, totalEntries: 2 });
});

test("clock changes don't jam the lock file or the kill switch", (t) => {
  const { config } = setup(t);
  const target = config.auditLogPath;
  fs.writeFileSync(`${target}.lock`, "");
  const ahead = new Date(Date.now() + 3600_000);
  fs.utimesSync(`${target}.lock`, ahead, ahead);
  const started = performance.now();
  assert.equal(withFileLock(target, () => "done"), "done");
  assert.ok(performance.now() - started < 1000);
  assert.ok(!fs.existsSync(`${target}.lock`));

  const circuit = new CircuitBreakerShield(config.circuitBreaker, config.killSwitchFile);
  const now = Date.now();
  const clock = t.mock.method(Date, "now", () => now + 86_400_000);
  for (let i = 0; i < 4; i++) circuit.checkBeforeCall("x", {});
  clock.mock.restore();
  for (let i = 0; i < 4; i++) assert.equal(circuit.checkBeforeCall("x", {}).allowed, true, "calls from the future don't add up");
});

test("spend caps cover every proxy, requests still running, and restarts", (t) => {
  const { config } = setup(t);
  const breaker = { ...config.circuitBreaker, maxSpendUsdPerHour: 1 };
  const log = new AuditLogger(config.auditLogPath, "w", "a");
  const start = (kill: string) => new CircuitBreakerShield(breaker, path.join(path.dirname(config.killSwitchFile), kill), undefined, (s) => log.spendSince(s));
  const one = start("K1");
  const release = one.reserve(0.9);
  release();
  release();
  assert.equal(one.checkBeforeCall("x", 1, 0.2).allowed, true, "a finished request no longer counts");
  one.reserve(0.9);
  assert.equal(one.checkBeforeCall("x", 2, 0.2).code, "SPEND_HOURLY_EXCEEDED");
  new AuditLogger(config.auditLogPath, "w", "b").log("LLM_REQUEST_ALLOWED", "ALLOW", { costUsd: 1.5 });
  assert.equal(start("K2").checkBeforeCall("x", 3, 0.01).code, "SPEND_HOURLY_EXCEEDED");
});
