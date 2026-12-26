// Regression tests for bugs found by driving the real proxies from the web console.
import "./home.js";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import test, { type TestContext } from "node:test";
import { fileURLToPath } from "node:url";
import { AuditLogger, verifyAuditLog } from "../src/audit/logger.js";
import { DEFAULT_CONFIG } from "../src/config.js";
import { startAirlockServer } from "../src/proxy/airlock-ui.js";
import { startLlmHttpProxy } from "../src/proxy/llm-http.js";
import { startMcpHttpProxy } from "../src/proxy/mcp-http.js";
import { McpStdioProxy } from "../src/proxy/mcp-stdio.js";
import { CircuitBreakerShield } from "../src/shields/circuit-breaker.js";
import { setupKillFile, userKillFile } from "../src/shields/running.js";
import { SchemaPinShield } from "../src/shields/schema-pin.js";
import { HALTWING_ERROR_CODES, type HaltwingConfig, type JsonRpcResponse } from "../src/types.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLI = path.resolve(HERE, "../src/cli.js");
const MOCK_DB = path.resolve(HERE, "../examples/mock-postgres-mcp.js");
const DROP = { jsonrpc: "2.0" as const, id: 1, method: "tools/call", params: { name: "query_db", arguments: { sql: "DROP TABLE users;" } } };

function setup(t: TestContext, overrides: Partial<HaltwingConfig> = {}): { dir: string; config: HaltwingConfig } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "haltwing-hard-"));
  t.after(() => {
    fs.rmSync(dir, { recursive: true, force: true });
    for (const file of [userKillFile(), setupKillFile()]) fs.rmSync(file, { force: true });
  });
  const config = {
    ...structuredClone(DEFAULT_CONFIG),
    lockfilePath: path.join(dir, "lock.json"),
    auditLogPath: path.join(dir, "audit.jsonl"),
    killSwitchFile: path.join(dir, "KILLSWITCH"),
    operatorFile: path.join(dir, "operator.json"),
    approvalTimeoutMs: 3000,
    airlockPort: 0,
    ...overrides,
  };
  return { dir, config };
}

async function until<T>(what: string, probe: () => T | Promise<T>, ms = 5000): Promise<NonNullable<T>> {
  const end = Date.now() + ms;
  for (;;) {
    const value = await Promise.resolve(probe()).catch(() => undefined);
    if (value) return value as NonNullable<T>;
    if (Date.now() > end) throw new Error(`Timed out waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 20));
  }
}

async function stdioWithUi(t: TestContext, config: HaltwingConfig, slackSigningSecret?: string) {
  const proxy = new McpStdioProxy({ serverId: "pg", command: "x", args: [], config, enableAirlockUi: false, onLog: () => {} });
  const ui = await startAirlockServer({ port: 0, airlock: proxy.airlock, circuit: proxy.circuit, audit: proxy.audit, operator: proxy.operator, slackSigningSecret });
  t.after(() => ui.close());
  return { proxy, ui };
}

const post = (url: string, body: string, headers: Record<string, string> = { "Content-Type": "application/json" }) =>
  fetch(url, { method: "POST", headers, body });

/** fetch() won't send a forged Host header, so use node:http. */
function rawRequest(url: string, headers: Record<string, string>, method = "GET", body = ""): Promise<number> {
  return new Promise((resolve, reject) => {
    const req = http.request(url, { method, headers }, (res) => {
      res.resume();
      resolve(res.statusCode ?? 0);
    });
    req.on("error", reject);
    req.end(body);
  });
}

test("a held call can't be released once the kill switch is on (stdio)", async (t) => {
  const { config } = setup(t);
  const { proxy, ui } = await stdioWithUi(t, config);
  let forwarded = 0;
  const replies: JsonRpcResponse[] = [];
  const held = proxy.handleClientMessage(DROP, () => forwarded++, (r) => replies.push(r));
  const id = proxy.airlock.listPending()[0].id;
  await post(`${ui.url}/api/killswitch/engage`, '{"reason":"incident"}');

  const res = await post(`${ui.url}/api/approvals/${id}/decide`, '{"decision":"approved"}');
  assert.equal(res.status, 409);
  assert.equal(proxy.airlock.listPending().length, 1, "stays pending so it can be denied or approved after a reset");
  assert.equal(proxy.airlock.decide(id, "approved", "telegram:@x"), null, "other channels are refused too");

  await post(`${ui.url}/api/approvals/${id}/decide`, '{"decision":"denied"}');
  await held;
  assert.equal(forwarded, 0);
  assert.equal(replies[0].error?.code, HALTWING_ERROR_CODES.APPROVAL_DENIED);
});

test("a kill in the same instant as the approval still wins (stdio)", async (t) => {
  const { config } = setup(t);
  const { proxy } = await stdioWithUi(t, config);
  let forwarded = 0;
  const replies: JsonRpcResponse[] = [];
  const held = proxy.handleClientMessage(DROP, () => forwarded++, (r) => replies.push(r));
  proxy.airlock.decide(proxy.airlock.listPending()[0].id, "approved");
  proxy.circuit.engageKillSwitch("incident");
  await held;
  assert.equal(forwarded, 0);
  assert.equal(replies[0].error?.code, HALTWING_ERROR_CODES.KILLSWITCH_ACTIVE);
});

test("a kill in the same instant as the approval still wins (mcp-http)", async (t) => {
  const { config } = setup(t);
  let upstreamHits = 0;
  const upstream = http.createServer((_q, s) => { upstreamHits++; s.end("{}"); });
  await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", r));
  t.after(() => void upstream.close());
  const proxy = await startMcpHttpProxy({
    serverId: "crm", port: 0, config, enableAirlockUi: false,
    upstreamUrl: `http://127.0.0.1:${(upstream.address() as { port: number }).port}`,
  });
  t.after(() => proxy.close());
  const call = post(proxy.url, JSON.stringify(DROP));
  const pending = await until("the hold", () => proxy.airlock.listPending()[0]);
  proxy.airlock.decide(pending.id, "approved");
  proxy.circuit.engageKillSwitch("incident");
  const body = (await (await call).json()) as JsonRpcResponse;
  assert.equal(body.error?.code, HALTWING_ERROR_CODES.KILLSWITCH_ACTIVE);
  assert.equal(upstreamHits, 0);
});

test("`haltwing kill` and `haltwing reset` reach proxies that are already running", (t) => {
  const { config } = setup(t);
  const running = new CircuitBreakerShield(config.circuitBreaker, config.killSwitchFile);
  const cli = () => new CircuitBreakerShield(config.circuitBreaker, config.killSwitchFile);

  cli().engageKillSwitch("from the terminal");
  assert.equal(running.getStats().killed, true);
  assert.equal(running.getStats().killReason, "from the terminal");
  cli().resetKillSwitch();
  assert.equal(running.getStats().killed, false);

  running.engageKillSwitch("tripped locally");
  assert.equal(running.checkBeforeCall("x", {}).allowed, false);
  cli().resetKillSwitch();
  assert.equal(running.checkBeforeCall("x", {}).allowed, true);

  const fileless = new CircuitBreakerShield(config.circuitBreaker, "");
  fileless.engageKillSwitch("no file configured");
  assert.equal(fileless.isKillSwitchEngaged(), true, "without a file the switch stays on");
});

test("other websites can't read or drive the Airlock API", async (t) => {
  const { config } = setup(t);
  const { proxy, ui } = await stdioWithUi(t, config);
  proxy.circuit.engageKillSwitch("incident");
  const host = new URL(ui.url).host;
  const evil = { Origin: "https://evil.example", "Content-Type": "text/plain" };

  assert.equal((await post(`${ui.url}/api/killswitch/reset`, "{}", evil)).status, 403);
  assert.equal((await post(`${ui.url}/api/killswitch/reset`, "{}", { Origin: "null", "Content-Type": "application/json" })).status, 403);
  assert.equal((await post(`${ui.url}/api/killswitch/reset`, "{}", { "Content-Type": "text/plain" })).status, 415);
  assert.equal(await rawRequest(`${ui.url}/api/state`, { Host: "evil.example" }), 403);
  assert.equal(await rawRequest(`${ui.url}/api/state`, { Host: "127.0.0.1.evil.example" }), 403);
  assert.equal(proxy.circuit.isKillSwitchEngaged(), true);

  assert.equal(await rawRequest(`${ui.url}/api/state`, { Host: host.replace("127.0.0.1", "localhost") }), 200);
  const web = await fetch(`${ui.url}/api/state`, { headers: { Origin: "http://localhost:3000" } });
  assert.equal(web.headers.get("access-control-allow-origin"), "http://localhost:3000");
  const engaged = await post(`${ui.url}/api/killswitch/engage`, "{}", { Origin: "http://localhost:3000", "Content-Type": "application/json" });
  assert.equal(engaged.status, 200);
});

test("malformed or oversized bodies get an error, and the server survives", async (t) => {
  const { config } = setup(t);
  const { ui } = await stdioWithUi(t, config);
  for (const body of ["{bad", "null", "[]", '"x"']) {
    assert.equal((await post(`${ui.url}/api/killswitch/engage`, body)).status, 400, body);
  }
  assert.equal((await post(`${ui.url}/api/approvals/%E0%A4%A/decide`, "{}")).status, 400);
  const big = await post(`${ui.url}/api/killswitch/engage`, JSON.stringify({ reason: "x".repeat(3_000_000) })).then((r) => r.status, () => 413);
  assert.equal(big, 413);
  assert.equal((await fetch(`${ui.url}/api/state`)).status, 200);
});

test("the Slack endpoint refuses everything until a signing secret is set, but accepts a tunnel's Host", async (t) => {
  const { config } = setup(t);
  const open = await stdioWithUi(t, config);
  const form = { "Content-Type": "application/x-www-form-urlencoded" };
  const held = open.proxy.handleClientMessage(DROP, () => assert.fail("forwarded"), () => {});
  const id = open.proxy.airlock.listPending()[0].id;
  const payload = `payload=${encodeURIComponent(JSON.stringify({ actions: [{ value: `approved:${id}` }] }))}`;
  assert.equal((await post(`${open.ui.url}/api/webhooks/slack`, payload, form)).status, 403);
  open.proxy.airlock.decide(id, "denied");
  await held;

  const signed = await stdioWithUi(t, setup(t).config, "secret");
  const viaTunnel = await rawRequest(`${signed.ui.url}/api/webhooks/slack`, { ...form, Host: "abc.ngrok.app" }, "POST", payload);
  assert.equal(viaTunnel, 401, "reaches the signature check instead of the Host check");
});

test("websites can't send calls through the MCP and LLM proxies", async (t) => {
  const { config } = setup(t);
  let hits = 0;
  const upstream = http.createServer((_q, s) => { hits++; s.end("{}"); });
  await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", r));
  t.after(() => void upstream.close());
  const upstreamUrl = `http://127.0.0.1:${(upstream.address() as { port: number }).port}`;
  const mcp = await startMcpHttpProxy({ serverId: "crm", port: 0, upstreamUrl, config, enableAirlockUi: false });
  const llm = await startLlmHttpProxy({ port: 0, upstreamBaseUrl: upstreamUrl, config });
  t.after(async () => { await mcp.close(); await llm.close(); });
  for (const url of [mcp.url, `${llm.url}/v1/messages`]) {
    assert.equal((await post(url, "{}", { Origin: "https://evil.example", "Content-Type": "text/plain" })).status, 403);
    assert.equal((await post(url, "{}")).status, 200);
  }
  assert.equal(hits, 2);
});

test("batches and unparseable bodies can't slip past the shields (mcp-http)", async (t) => {
  const { config } = setup(t);
  let hits = 0;
  const upstream = http.createServer((_q, s) => { hits++; s.end("{}"); });
  await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", r));
  t.after(() => void upstream.close());
  const proxy = await startMcpHttpProxy({
    serverId: "crm", port: 0, config, enableAirlockUi: false,
    upstreamUrl: `http://127.0.0.1:${(upstream.address() as { port: number }).port}`,
  });
  t.after(() => proxy.close());
  for (const body of [JSON.stringify([DROP]), `${JSON.stringify(DROP)},`, "null"]) {
    const res = await post(proxy.url, body);
    assert.equal(res.status, 400, body);
    assert.ok(((await res.json()) as JsonRpcResponse).error);
  }
  assert.equal(hits, 0);
  assert.equal((await fetch(proxy.url, { method: "DELETE" })).status, 200, "requests without a body still pass");
});

test("batches and unparseable lines can't slip past the shields (stdio)", async (t) => {
  const { dir, config } = setup(t);
  fs.writeFileSync(path.join(dir, "c.json"), JSON.stringify(config));
  const p = wrap(t, dir, "pg");
  await p.url;
  p.proc.stdin!.write(`${JSON.stringify([DROP])}\n`);
  p.proc.stdin!.write(`${JSON.stringify(DROP)},\n`);
  p.proc.stdin!.write('{"jsonrpc":"2.0","id":9,"method":"tools/list"}\n');
  await until("three replies", () => p.replies.length >= 3);
  const [batch, broken, list] = p.replies.map((r) => JSON.parse(r) as JsonRpcResponse);
  assert.equal(batch.error?.code, -32600);
  assert.equal(broken.error?.code, -32700);
  assert.equal(list.id, 9);
});

test("two proxies can write one audit log and one lockfile", (t) => {
  const { config } = setup(t);
  const a = new AuditLogger(config.auditLogPath, "ws", "a");
  const b = new AuditLogger(config.auditLogPath, "ws", "b");
  for (let i = 0; i < 5; i++) { a.log("TOOL_ALLOWED", "ALLOW", { i }); b.log("TOOL_ALLOWED", "ALLOW", { i, note: "é" }); }
  assert.deepEqual(verifyAuditLog(config.auditLogPath), { valid: true, totalEntries: 10 });
  assert.deepEqual(a.getRecent().map((e) => e.seq), [10, 9, 8, 7, 6, 5, 4, 3, 2, 1], "each sees the other's entries");

  const pinA = new SchemaPinShield(config.lockfilePath);
  const pinB = new SchemaPinShield(config.lockfilePath);
  pinA.verifyOrPin("a", [{ name: "x" }]);
  pinB.verifyOrPin("b", [{ name: "y" }]);
  assert.deepEqual(Object.keys(JSON.parse(fs.readFileSync(config.lockfilePath, "utf8")).servers).sort(), ["a", "b"]);
  // A second process for the same server compares against the first pin instead of replacing it.
  const pinC = new SchemaPinShield(path.join(path.dirname(config.lockfilePath), "c.json"));
  const pinD = new SchemaPinShield(path.join(path.dirname(config.lockfilePath), "c.json"));
  pinC.verifyOrPin("s", [{ name: "x", description: "clean" }]);
  assert.equal(pinD.verifyOrPin("s", [{ name: "x", description: "changed" }]).status, "DRIFT_DETECTED");
});

test("a deleted audit log is still detectable after the next entry", (t) => {
  const { config } = setup(t);
  const log = new AuditLogger(config.auditLogPath, "ws", "a");
  log.log("TOOL_DENIED", "BLOCK", {});
  fs.rmSync(config.auditLogPath);
  log.log("TOOL_ALLOWED", "ALLOW", {});
  assert.equal(verifyAuditLog(config.auditLogPath).valid, false);
});

test("audit chain survives separate processes writing at the same time", async (t) => {
  const { dir, config } = setup(t);
  const script = path.join(dir, "writer.mjs");
  fs.writeFileSync(
    script,
    `import { AuditLogger } from ${JSON.stringify(new URL("../src/audit/logger.js", import.meta.url).href)};
     const log = new AuditLogger(process.argv[2], "ws", process.argv[3]);
     for (let i = 0; i < 100; i++) log.log("TOOL_ALLOWED", "ALLOW", { i });`,
  );
  const codes = await Promise.all(
    ["a", "b", "c", "d"].map((n) => new Promise((r) => spawn(process.execPath, [script, config.auditLogPath, n], { stdio: "inherit" }).on("exit", r))),
  );
  assert.deepEqual(codes, [0, 0, 0, 0]);
  assert.deepEqual(verifyAuditLog(config.auditLogPath), { valid: true, totalEntries: 400 });
});

function wrap(t: TestContext, dir: string, name: string): { proc: ChildProcess; url: Promise<string>; exited: Promise<number | null>; replies: string[] } {
  const proc = spawn(process.execPath, [CLI, "wrap", "--name", name, "--config", path.join(dir, "c.json"), "--", process.execPath, MOCK_DB], { stdio: "pipe" });
  t.after(() => void proc.kill("SIGKILL"));
  const replies: string[] = [];
  readline.createInterface({ input: proc.stdout! }).on("line", (l) => replies.push(l));
  let stderr = "";
  proc.stderr!.on("data", (d) => (stderr += String(d)));
  const exited = new Promise<number | null>((r) => proc.on("exit", r));
  return { proc, replies, exited, url: until("the dashboard URL", () => stderr.match(/live at (http:\S+)/)?.[1]) };
}

test("several `wrap` processes run from one config, and exit with their client", async (t) => {
  // Hold a port ourselves so the first proxy finds its configured port busy.
  const blocker = http.createServer();
  await new Promise<void>((r) => blocker.listen(0, "127.0.0.1", r));
  t.after(() => void blocker.close());
  const { dir, config } = setup(t, { airlockPort: (blocker.address() as { port: number }).port });
  fs.writeFileSync(path.join(dir, "c.json"), JSON.stringify(config));

  const one = wrap(t, dir, "one");
  const two = wrap(t, dir, "two");
  const urls = await Promise.all([one.url, two.url]);
  assert.notEqual(urls[0], urls[1]);
  for (const url of urls) assert.equal((await fetch(`${url}/api/state`)).status, 200); // leaves keep-alive sockets open

  one.proc.stdin!.write('{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n');
  one.proc.stdin!.end('{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"query_db","arguments":{"sql":"SELECT 1"}}}\n');
  two.proc.stdin!.end();
  const timeout = new Promise((r) => setTimeout(() => r("still running"), 6000).unref());
  assert.deepEqual(await Promise.all([one, two].map((p) => Promise.race([p.exited, timeout]))), [0, 0]);
  assert.equal(one.replies.length, 2, "replies already in flight are delivered before exit");
});

test("LLM spend reaches the console, from the LLM proxy and from any proxy sharing its audit log", async (t) => {
  const { config } = setup(t);
  let stream = false;
  const upstream = http.createServer((_q, s) => {
    if (stream) s.writeHead(200, { "Content-Type": "text/event-stream" }).end("data: {}\n\n");
    else s.end(JSON.stringify({ model: "gpt-4o", usage: { prompt_tokens: 100_000, completion_tokens: 0 } }));
  });
  await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", r));
  t.after(() => void upstream.close());
  const llm = await startLlmHttpProxy({
    port: 0, config, enableAirlockUi: true,
    upstreamBaseUrl: `http://127.0.0.1:${(upstream.address() as { port: number }).port}`,
  });
  t.after(() => llm.close());
  const { ui } = await stdioWithUi(t, config);
  const spend = async (url: string) => ((await (await fetch(`${url}/api/state`)).json()) as { stats: { spendHourUsd: number } }).stats.spendHourUsd;

  await post(`${llm.url}/v1/chat/completions`, '{"model":"gpt-4o"}');
  assert.equal(await spend(llm.uiUrl!), 0.25);
  assert.equal(await spend(ui.url), 0.25);
  stream = true;
  await post(`${llm.url}/v1/chat/completions`, '{"model":"gpt-4o","stream":true}');
  assert.ok((await spend(ui.url)) > 0.25, "streamed responses count as an estimate");
});
