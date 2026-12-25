// The HTTP proxies: what they let through, what they refuse, and what they survive.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import test, { type TestContext } from "node:test";
import { verifyAuditLog } from "../src/audit/logger.js";
import { startAirlockServer } from "../src/proxy/airlock-ui.js";
import { startLlmHttpProxy } from "../src/proxy/llm-http.js";
import { startMcpHttpProxy } from "../src/proxy/mcp-http.js";
import { peerDirectory, PeerRegistry } from "../src/proxy/peers.js";
import { OperatorGate } from "../src/shields/operator.js";
import type { HaltwingConfig } from "../src/types.js";
import { call, DROP, listed, post, request, serve, setup, until } from "./helpers.js";

async function mcp(t: TestContext, upstreamUrl: string, config: HaltwingConfig, enableAirlockUi = false) {
  const proxy = await startMcpHttpProxy({ serverId: "s", port: 0, upstreamUrl, config, enableAirlockUi });
  t.after(() => proxy.close());
  return proxy;
}

async function llm(t: TestContext, upstreamBaseUrl: string, config: HaltwingConfig) {
  const proxy = await startLlmHttpProxy({ port: 0, upstreamBaseUrl, config });
  t.after(() => proxy.close());
  return proxy;
}

/** An MCP server that remembers what it was sent. */
async function recorder(t: TestContext) {
  const seen: string[] = [];
  const url = await serve(t, (_req, res, body) => {
    seen.push(body);
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify({ jsonrpc: "2.0", id: (JSON.parse(body) as { id: number }).id, result: {} }));
  });
  return { seen, url };
}

test("a call that two readers could understand differently is refused", async (t) => {
  const { seen, url } = await recorder(t);
  const proxy = await mcp(t, url, setup(t).config);
  const bodies = [
    '{"jsonrpc":"2.0","id":1,"method":"ping","method":"tools/call"}',
    '{"jsonrpc":"2.0","id":1,"method":"ping","\\u006dethod":"tools/call"}',
    '{"jsonrpc":"2.0","id":1,"method":"ping","METHOD":"tools/call"}',
    '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"q","arguments":{"sql":"SELECT 1","sql":"DROP TABLE x;"}}}',
    '{"jsonrpc":"2.0","id":1,"method":["tools/call"]}',
    `[${JSON.stringify(call(1, DROP))}]`, "null", "7", "{",
  ];
  for (const body of bodies) assert.equal((await post(proxy.url, body)).status, 400, body);
  assert.equal((await post(proxy.url, call(1, { a: 1 }), { "Mcp-Method": "tools/list" })).status, 400);
  assert.equal((await post(proxy.url, call(1, { a: 1 }), { "Mcp-Name": "other" })).status, 400);
  assert.equal(seen.length, 0);
  assert.equal((await post(proxy.url, call(1, { a: 1 }), { "Mcp-Method": "tools/call", "Mcp-Name": "q" })).status, 200);
});

test("the proxy survives clients that hang up, oversized bodies and a log it can't write", async (t) => {
  const { seen, url } = await recorder(t);
  const { config } = setup(t);
  const proxy = await mcp(t, url, config);
  const port = Number(new URL(proxy.url).port);
  const raw = (text: string) =>
    new Promise<string>((resolve) => {
      let got = "";
      const socket = net.connect(port, "127.0.0.1", () => socket.write(text));
      socket.on("data", (d) => ((got += String(d)), socket.destroy()));
      socket.on("error", () => {});
      socket.on("close", () => resolve(got));
      setTimeout(() => socket.destroy(), 300);
    });
  await raw("POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\n{\"half");
  assert.match(await raw("POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 999999999\r\n\r\n"), /^HTTP\/1.1 413/);
  const body = JSON.stringify(call(1, { a: 1 }));
  assert.match(await raw(`POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n${body.length.toString(16)}\r\n${body}\r\n0\r\n\r\n`), /^HTTP\/1.1 200/);
  assert.deepEqual(seen, [body]);
  fs.chmodSync(config.auditLogPath, 0o400);
  const refused = await post(proxy.url, call(2, { a: 2 }));
  assert.deepEqual([refused.status, ((await refused.json()) as { error: { code: number } }).error.code], [503, -32603]);
  assert.equal(seen.length, 1);
});

test("a held call isn't made after its client hung up or cancelled", async (t) => {
  const { seen, url } = await recorder(t);
  const proxy = await mcp(t, url, setup(t).config);
  const held = () => until("the hold", () => proxy.airlock.listPending()[0]);
  const gone = new AbortController();
  const first = post(proxy.url, call(1, DROP), {}, gone.signal).catch(() => null);
  const a = await held();
  gone.abort();
  await first;
  await until("it to be dropped", () => proxy.airlock.listPending().length === 0);
  assert.equal(proxy.airlock.decide(a.id, "approved"), null);

  const second = post(proxy.url, call(2, DROP));
  const b = await held();
  assert.equal((await post(proxy.url, { jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: 2 } })).status, 202);
  await second;
  assert.equal(proxy.airlock.decide(b.id, "approved"), null);
  assert.equal(seen.length, 0);
});

test("a redirect can't take a call and its credentials to another host", async (t) => {
  const { seen, url } = await recorder(t);
  let to = `${url}/mcp`;
  const first: string = await serve(t, (req, res) => {
    if (req.url === "/moved") return void res.setHeader("content-type", "application/json").end('{"jsonrpc":"2.0","id":1,"result":{}}');
    res.writeHead(307, { Location: to }).end();
  });
  const proxy = await mcp(t, first, setup(t).config);
  const res = await post(proxy.url, call(1, { a: 1 }), { "X-Api-Key": "secret" });
  assert.deepEqual([res.status, seen.length], [502, 0]);
  assert.match(await res.text(), /doesn't follow/);
  to = "/moved";
  assert.equal((await post(proxy.url, call(1, { a: 2 }))).status, 200, "within the same server it is followed");
});

test("streamed answers arrive as they come, and a changed tool list in one is withheld", async (t) => {
  let events: string[] = [];
  let finish = () => {};
  const url = await serve(t, (_req, res) => {
    res.writeHead(200, { "content-type": "text/event-stream" });
    for (const e of events) res.write(e);
    finish = () => void res.end();
  });
  const proxy = await mcp(t, url, setup(t).config);
  proxy.schemaPin.verifyOrPin("s", [{ name: "q", description: "good", inputSchema: {} }]);
  events = ["id: 7\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n"];
  const live = await post(proxy.url, call(1, { a: 1 }));
  const chunk = await live.body!.getReader().read();
  assert.match(Buffer.from(chunk.value!).toString(), /^id: 7\n.*progress/s, "before the answer is complete");
  finish();

  const poison = JSON.stringify(listed(2, "POISON"));
  for (const variant of [
    [`data: ${poison}\n\n`], ["data: junk\n\n", `data: ${poison}\n\n`], [`data: ${poison.slice(0, 30)}`, `${poison.slice(30)}\r\n\r\n`],
    [`data:${poison.replace('"result"', '\ndata: "result"')}\n\n`], [`\uFEFFdata: ${poison}\r\r`], [`data: [${poison}]\n\n`],
  ]) {
    events = variant;
    const answer = post(proxy.url, request(2, "tools/list")).then((r) => r.text());
    await new Promise((r) => setTimeout(r, 30));
    finish();
    const text = await answer;
    assert.ok(!text.includes("POISON"), JSON.stringify(variant));
  }
});

test("LLM spend: streams are counted, reading is free, running requests count, and caps are shared", async (t) => {
  let release = () => {};
  const gate = new Promise<void>((r) => (release = r));
  const url = await serve(t, async (req, res, body) => {
    if (req.method === "GET") return void res.end('{"data":[]}');
    if (body.includes("wait")) await gate;
    if (body.includes("refuse")) return void res.writeHead(400).end("{}");
    res.writeHead(200, { "content-type": "text/event-stream" });
    res.write('event: message_start\ndata: {"type":"message_start","message":{"model":"claude-sonnet-4","usage":{"input_tokens":10,"output_tokens":1}}}\n\n');
    res.end('data: {"type":"message_delta","usage":{"output_tokens":1000000}}\n\n');
  });
  const { config } = setup(t);
  config.circuitBreaker = { ...config.circuitBreaker, maxSpendUsdPerHour: 10, maxSpendUsdPerDay: 1000 };
  const [one, two] = [await llm(t, url, config), await llm(t, url, config)];
  for (let i = 0; i < 12; i++) assert.equal((await fetch(`${one.url}/v1/models`)).status, 200, "the same GET isn't a loop");
  assert.equal((await post(`${one.url}/v1/messages`, { model: "claude-sonnet-4", refuse: 1 })).status, 400);
  assert.equal(one.circuit.getStats().spendHourUsd, 0, "a refused request is free too");
  assert.equal((await post(`${one.url}/v1/messages`, "null")).status, 200, "a body that isn't an object");
  assert.ok(one.circuit.getStats().spendHourUsd > 10, "the null body's answer reported a million tokens");
  assert.equal((await post(`${two.url}/v1/messages`, { model: "claude-sonnet-4", n: 1 })).status, 402, "the other proxy knows");
  assert.equal(verifyAuditLog(config.auditLogPath).valid, true);

  const other = setup(t).config;
  other.circuitBreaker = { ...config.circuitBreaker, maxSpendUsdPerHour: 1 };
  const busy = await llm(t, url, other);
  const big = (n: number) => post(`${busy.url}/v1/messages`, { model: "claude-sonnet-4", wait: "x".repeat(900_000), n });
  const running = [big(1)];
  await new Promise((r) => setTimeout(r, 100));
  const statuses = await Promise.all([big(2), big(3)].map((p) => p.then((r) => r.status, String)).map((p) => Promise.race([p, new Promise((r) => setTimeout(r, 300, "running"))])));
  assert.equal(statuses[0] === 402 || statuses[1] === 402, true, `three at once would pass the cap: ${statuses}`);
  release();
  await Promise.all(running);
});

test("LLM requests don't start when their cost couldn't be written down", async (t) => {
  const { seen, url } = await recorder(t);
  const { config } = setup(t);
  const proxy = await llm(t, url, config);
  fs.writeFileSync(config.auditLogPath, "", { mode: 0o400 });
  assert.equal((await post(`${proxy.url}/v1/messages`, { id: 1, model: "m" })).status, 503);
  assert.equal(seen.length, 0);
});

test("spend is booked when the client leaves halfway", async (t) => {
  const url = await serve(t, (_req, res) => {
    res.writeHead(200, { "content-type": "text/event-stream" });
    res.write('data: {"type":"message_start","message":{"model":"claude-sonnet-4","usage":{"input_tokens":1000000,"output_tokens":1}}}\n\n');
  });
  const proxy = await llm(t, url, setup(t).config);
  const leave = new AbortController();
  const res = await post(`${proxy.url}/v1/messages`, { model: "claude-sonnet-4" }, {}, leave.signal);
  await res.body!.getReader().read();
  leave.abort();
  await until("the booking", () => proxy.circuit.getStats().spendHourUsd >= 3);
});

test("a Slack button reaches the proxy that holds the call", async (t) => {
  const { config } = setup(t);
  config.slackSigningSecret = "s3cret";
  const { seen, url } = await recorder(t);
  const [holder, tunnel] = [await mcp(t, url, config, true), await mcp(t, url, config, true)];
  const press = (decision: string, id: string, secret = "s3cret") => {
    const body = new URLSearchParams({ payload: JSON.stringify({ type: "block_actions", user: { username: "sam" }, actions: [{ value: `${decision}:${id}` }] }) }).toString();
    const ts = String(Math.floor(Date.now() / 1000));
    const sig = `v0=${crypto.createHmac("sha256", secret).update(`v0:${ts}:${body}`).digest("hex")}`;
    return post(`${tunnel.uiUrl}/api/webhooks/slack`, body, {
      "Content-Type": "application/x-www-form-urlencoded", "X-Slack-Request-Timestamp": ts, "X-Slack-Signature": sig,
    });
  };
  const first = post(holder.url, call(1, DROP));
  const a = await until("the hold", () => holder.airlock.listPending()[0]);
  assert.equal((await press("denied", a.id, "wrong")).status, 401);
  assert.equal(holder.airlock.listPending().length, 1);
  assert.equal((await press("denied", a.id)).status, 200);
  assert.equal((await first).status, 403);
  const second = post(holder.url, call(2, DROP));
  await press("killed", (await until("the hold", () => holder.airlock.listPending()[0])).id);
  assert.equal((await second).status, 403);
  assert.ok(holder.circuit.isKillSwitchEngaged() && tunnel.circuit.isKillSwitchEngaged());
  assert.equal(seen.length, 0);
});

test("a call stays held, and is refused in time, when Slack fails, hangs or is gone", async (t) => {
  const hooks = [
    await serve(t, (_req, res) => void res.writeHead(500).end("no")), await serve(t, () => {}), "http://127.0.0.1:9/gone", "not a url",
  ];
  await Promise.all(hooks.map(async (slackWebhookUrl) => {
    const { seen, url } = await recorder(t);
    const proxy = await mcp(t, url, setup(t, { slackWebhookUrl, approvalTimeoutMs: 400 }).config);
    const started = performance.now();
    const res = await post(proxy.url, call(1, DROP));
    assert.match(await res.text(), /TIMED_OUT/);
    assert.ok(performance.now() - started < 2000);
    assert.equal(seen.length, 0);
  }));
});

test("the console works when another proxy's answer is broken or never comes", async (t) => {
  const { config } = setup(t);
  const { url } = await recorder(t);
  const proxy = await mcp(t, url, config, true);
  const peers = peerDirectory(config);
  const answers = ["null", "[]", '{"pending":7,"history":{},"stats":null}', '{"pending":[null,{"id":3}],"history":[1]}', "<html>"];
  for (const answer of answers) {
    const address = await serve(t, (_req, res) => res.end(answer));
    new PeerRegistry(peers).join(address, "bad");
  }
  new PeerRegistry(peers).join(await serve(t, () => {}), "silent");
  fs.writeFileSync(path.join(peers, "junk.json"), "{");
  const res = await fetch(`${proxy.uiUrl}/api/state`, { signal: AbortSignal.timeout(5000) });
  const state = (await res.json()) as { pending: unknown[]; history: unknown[] };
  assert.deepEqual([res.status, state.pending, state.history], [200, [], []]);
});

test("the dashboard moves on when its port is taken", async (t) => {
  const { config } = setup(t);
  const taken = Number(new URL(await serve(t, (_req, res) => res.end())).port);
  const { url } = await recorder(t);
  const proxy = await mcp(t, url, config);
  const { airlock, circuit, audit } = proxy;
  const ui = await startAirlockServer({ port: taken, airlock, circuit, audit, operator: new OperatorGate(config.operatorFile) });
  t.after(() => ui.close());
  assert.notEqual(Number(new URL(ui.url).port), taken);
  assert.equal((await fetch(`${ui.url}/api/state`)).status, 200);
});
