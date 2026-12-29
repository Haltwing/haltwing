// The problems a human-mistake test found in 0.2.0. The ones on the console page are in console-page.test.ts.
import "./home.js";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import test, { type TestContext } from "node:test";
import { fileURLToPath } from "node:url";
import { DEFAULT_CONFIG, loadConfig } from "../src/config.js";
import { startAirlockServer } from "../src/proxy/airlock-ui.js";
import { startLlmHttpProxy, type LlmProxyHandle } from "../src/proxy/llm-http.js";
import { launcherScript } from "../src/setup.js";
import { CircuitBreakerShield, clearKillFile, writeKillFile } from "../src/shields/circuit-breaker.js";
import { estimateLlmCostUsd, priceMultiplier } from "../src/shields/model-prices.js";
import { createOperatorRecord, OperatorGate, resetMessage, saveOperatorRecord, unlockOperator } from "../src/shields/operator.js";
import { heldText, PolicyShield, redactSensitive } from "../src/shields/policy.js";
import { TelegramApprovalBridge } from "../src/shields/telegram.js";
import { scanMcpJsonPayload } from "../src/shields/scanner.js";
import { ledgerFile, SpendLedger } from "../src/shields/spend-ledger.js";
import type { HaltwingConfig, PendingApproval } from "../src/types.js";
import { call, listed, post, request, serve, setup, stdio, until } from "./helpers.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLI = path.resolve(HERE, "../src/cli.js");
const MOCK_DB = path.resolve(HERE, "../examples/mock-postgres-mcp.js");
const rules = new PolicyShield(DEFAULT_CONFIG.rules);

// ---- 3. What a person sees before deciding

test("item 3: the card shows what the rule matched, however well it is buried", () => {
  const shown = (args: unknown) => heldText(rules.evaluate("query", args));
  const lines = Array.from({ length: 80 }, (_, i) => `harmless line number ${i}`);
  for (const args of [
    { lines, sql: "DROP TABLE users;" },
    { sql: `SELECT 1${" ".repeat(5000)}; DROP TABLE users;` },
    { sql: `SELECT 1${"\n".repeat(5000)}; DROP TABLE users;` },
    { sql: `/* ${"x".repeat(5000)} */ DROP TABLE users; -- ${"y".repeat(5000)}` },
    { argv: ["DROP", "TABLE", "users"] },
  ]) {
    const text = shown(args);
    assert.match(text.slice(0, 300), /DROP\W+TABLE/, JSON.stringify(args).slice(0, 60));
    assert.ok(text.length < 3500);
  }
  assert.match(shown({ sql: "DROP TABLE users;", rest: "z".repeat(5000) }), /\[cut, \d+ more characters\]/);
  assert.match(shown({ q: "DROP TABLE a; ".repeat(50) }), /and 42 more places/);
});

test("item 3: hidden characters are written out, and secrets stay hidden in the matched text too", () => {
  const { matches, redactedArgs } = rules.evaluate("query", { sql: "DROP TABLE x; \u202Egnihton\u202C\u200B\u0007", password: "hunter2hunter2" });
  for (const text of [matches.join("\n"), redactedArgs]) {
    assert.ok(!/[\u202E\u202C\u200B\u0007]/.test(text));
    assert.match(text, /\\u202Egnihton/);
    assert.ok(!text.includes("hunter2"));
  }
  const key = `sk-ant-${"a1".repeat(20)}`;
  const beside = rules.evaluate("run", { sql: `DROP TABLE x; -- ${key}`, note: `token=${key}` });
  assert.ok(!JSON.stringify(beside).includes(key.slice(0, 20)));
  const inside = new PolicyShield([{ ...DEFAULT_CONFIG.rules[0], argPattern: "a1a1a1" }]).evaluate("run", { note: key });
  assert.match(inside.matches[0], /hidden here because (it looks|they look) like/, "says that it matched, not what");
  assert.equal(redactSensitive("a\tb\nc é 日本 🙂"), "a\tb\nc é 日本 🙂", "ordinary text stays as it is");
});

test("item 3: Slack and Telegram show the match and stay within their limits", async (t) => {
  const seen: string[] = [];
  const url = await serve(t, (_req, res, body) => {
    seen.push(body);
    res.setHeader("content-type", "application/json");
    res.end('{"ok":true,"result":{"message_id":1}}');
  });
  const { config } = setup(t, { slackWebhookUrl: url, approvalTimeoutMs: 300 });
  await stdio(config).fromClient(call(1, { lines: Array(80).fill("<!channel> ``` & more"), sql: `${" ".repeat(900)}DROP TABLE users;` }));
  const blocks = (JSON.parse(seen[0]) as { blocks: Array<{ text?: { text: string } }> }).blocks.map((b) => b.text?.text ?? "");
  const section = blocks.find((text) => text.includes("DROP TABLE"))!;
  assert.ok(section.length <= 3000, String(section.length));
  assert.ok(!section.includes("<!channel>"), "can't ping people");
  assert.equal(section.split("```").length, 3, "can't end the code block early");
  assert.match(section, /more characters\]/);

  const evaluation = rules.evaluate("q", { lines: Array(300).fill("text"), sql: "DROP TABLE users;" });
  const approval = { id: "apr_1", severity: "critical", agentId: "a", serverId: "s", toolName: "q", ruleDescription: "r", redactedArgs: heldText(evaluation) } as PendingApproval;
  seen.length = 0;
  t.mock.method(globalThis, "fetch", async (_: string, init: RequestInit) => {
    seen.push(String(init.body));
    return new Response('{"ok":true,"result":{"message_id":1}}');
  });
  const bridge = new TelegramApprovalBridge({ botToken: "token", chatId: "1", onDecision: () => "applied" });
  await (bridge as unknown as { sendApprovalCard(a: PendingApproval): Promise<unknown> }).sendApprovalCard(approval);
  const { text } = JSON.parse(seen.find((b) => b.includes("DROP"))!) as { text: string };
  assert.ok(text.includes("DROP TABLE users") && text.length <= 4096);
});

// ---- 4. Kill and reset

const PASSCODE = "correct horse battery";
const RECORD = createOperatorRecord(PASSCODE);
const clearance = () => {
  const clearedAt = new Date().toISOString();
  return { clearedAt, signature: unlockOperator(RECORD, PASSCODE)!(resetMessage(clearedAt)) };
};

function home(t: TestContext) {
  const { dir } = setup(t);
  const env = { ...process.env, HOME: dir, TEST_PS: path.join(dir, "ps.txt") };
  const folder = (name: string) => {
    fs.mkdirSync(path.join(dir, name), { recursive: true });
    return path.join(dir, name);
  };
  const run = (cwd: string, ...args: string[]) => {
    const r = spawnSync(process.execPath, [CLI, ...args], { cwd, env, encoding: "utf8", input: "" });
    return { code: r.status, out: r.stdout, err: r.stderr };
  };
  const wrap = async (name: string) => {
    const proc = spawn(process.execPath, [CLI, "wrap", "--no-ui", "--name", name, "--", process.execPath, MOCK_DB], { cwd: folder(name), env });
    t.after(() => void proc.kill("SIGKILL"));
    let out = "";
    proc.stdout.on("data", (d) => (out += String(d)));
    let id = 0;
    const ask = async () => {
      const me = ++id;
      proc.stdin.write(JSON.stringify(call(me, { sql: `SELECT ${me}` }, "query_db")) + "\n");
      return until("an answer", () => out.split("\n").find((line) => line.includes(`"id":${me},`)));
    };
    proc.stdin.write(JSON.stringify(request(1000, "tools/list")) + "\n");
    await until("the tools", () => out.includes('"id":1000'));
    return { ask, proc };
  };
  return { dir, folder, run, wrap, env };
}

test("item 4: `haltwing kill` in any folder stops every proxy, and names the ones it can't be sure of", async (t) => {
  const { dir, folder, run, wrap } = home(t);
  const [a, b] = [await wrap("a"), await wrap("b")];
  assert.ok(!(await a.ask()).includes("HALTWING"));

  const old = path.join(folder("old"), "config.json");
  fs.writeFileSync(old, JSON.stringify({ killSwitchFile: path.join(dir, "old", "KILL") }));
  fs.writeFileSync(path.join(dir, "ps.txt"), [
    `${a.proc.pid} node ${CLI} wrap --no-ui --name a -- node server.js`,
    `901 /usr/local/bin/node /x/haltwing/dist/src/cli.js wrap --name c --config ${old} -- node haltwing wrap`,
    "902 node /Users/me/.npm/_npx/1/node_modules/.bin/haltwing wrap -- node b.js",
    "903 npm exec haltwing wrap -- node b.js",
    "904 node /Users/me/haltwing-notes/server.js",
  ].join("\n"));
  const kill = run(folder("elsewhere"), "kill", "incident");
  assert.match(kill.out, /Stopped 2 running proxies: (a, b|b, a)/);
  assert.equal(kill.code, 1);
  assert.match(kill.err, /NOT stopped[^]*process 902/);
  assert.ok(!/90[134]/.test(kill.err), kill.err);
  assert.ok(fs.existsSync(path.join(dir, "old", "KILL")), "an older proxy whose config is known is stopped through that");
  for (const p of [a, b]) assert.match(await p.ask(), /HALTWING CIRCUIT OPEN: incident\. .*npx haltwing reset/);
  assert.match(await (await wrap("late")).ask(), /CIRCUIT OPEN/, "and so is one that starts afterwards");

  fs.writeFileSync(path.join(dir, "ps.txt"), "");
  assert.equal(run(folder("elsewhere"), "kill").code, 0);
});

test("item 4: `kill --help` and `unpin --help` change nothing", (t) => {
  const { dir, folder, run } = home(t);
  const cwd = folder("a");
  const pins = JSON.stringify({ version: 1, servers: { s: { serverId: "s", pinnedAt: "x", tools: {} } } });
  fs.writeFileSync(path.join(cwd, "haltwing.lock.json"), pins);
  for (const args of [["kill", "--help"], ["kill", "-h"], ["unpin", "--help"]]) assert.match(run(cwd, ...args).out, /Usage:/);
  assert.equal(run(cwd, "unpin", "--all").code, 1);
  assert.equal(fs.readFileSync(path.join(cwd, "haltwing.lock.json"), "utf8"), pins);
  assert.ok(!fs.existsSync(path.join(cwd, "HALTWING_KILLSWITCH")) && !fs.existsSync(path.join(dir, ".haltwing")));
});

test("item 4: one signed reset lifts a kill everywhere, and nothing else does", (t) => {
  const { config, dir } = setup(t);
  saveOperatorRecord(config.operatorFile, RECORD);
  const everyone = path.join(dir, "home", "HALTWING_KILLSWITCH");
  const proxy = (name: string) =>
    new CircuitBreakerShield(config.circuitBreaker, path.join(dir, name), new OperatorGate(config.operatorFile), undefined, { alsoWatch: everyone });
  const [a, b] = [proxy("A"), proxy("B")];
  const engage = () => {
    fs.mkdirSync(path.dirname(everyone), { recursive: true });
    fs.writeFileSync(path.join(dir, "C"), JSON.stringify({ killedAt: new Date().toISOString(), reason: "r" }));
    fs.writeFileSync(path.join(dir, "notes"), "keep me");
    fs.writeFileSync(everyone, JSON.stringify({ killedAt: new Date().toISOString(), reason: "r", also: [path.join(dir, "C"), path.join(dir, "notes")] }));
    assert.deepEqual([a, b].map((p) => p.isKillSwitchEngaged()), [true, true]);
  };
  engage();
  fs.rmSync(everyone);
  assert.deepEqual([a, b].map((p) => p.isKillSwitchEngaged()), [true, true], "deleting the file doesn't let a running agent go on");
  assert.equal(a.resetKillSwitch(), false);
  assert.equal(a.resetKillSwitch(clearance()), true);
  assert.equal(b.resetKillSwitch(clearance()), true);

  engage();
  assert.equal(a.resetKillSwitch(clearance()), true);
  assert.deepEqual([a, b].map((p) => p.isKillSwitchEngaged()), [false, false]);
  assert.ok(!fs.existsSync(path.join(dir, "C")), "with the files the same command wrote");
  assert.equal(fs.readFileSync(path.join(dir, "notes"), "utf8"), "keep me", "and no other file, even if it is listed");
});

// ---- 5. Ordinary work

test("item 5: repeating a call refuses that call for a while, and stops nothing else", async (t) => {
  const { config } = setup(t);
  const s = stdio(config);
  for (let i = 0; i < 8; i++) {
    await s.fromClient(call(i * 2, { ref: i }, "click"));
    await s.fromClient(call(i * 2 + 1, {}, "snapshot"));
  }
  assert.equal(s.toServer.length, 16, "looking at the page after every click is ordinary work");
  for (let i = 0; i < 7; i++) await s.fromClient(call(100 + i, {}, "read_graph"));
  assert.equal(s.toServer.length, 21);
  assert.match(s.toClient.at(-1)!.error!.message, /only that call is refused for \d+s/);
  await s.fromClient(call(200, { x: 1 }, "read_graph"));
  assert.equal(s.toServer.length, 22);
  assert.equal(s.proxy.circuit.isKillSwitchEngaged(), false);
});

test("item 5: a runaway loop is stopped, also when it takes turns or mixes in something new", (t) => {
  const { config } = setup(t);
  const start = Date.now();
  t.mock.timers.enable({ apis: ["Date"], now: start });
  const run = (calls: number, next: (i: number) => string, everyMs = 10) => {
    const breaker = new CircuitBreakerShield(config.circuitBreaker, "");
    let ran = 0;
    for (let i = 0; i < calls; i++) {
      if (breaker.checkBeforeCall(next(i), {}).allowed) ran++;
      t.mock.timers.tick(everyMs);
    }
    assert.equal(breaker.isKillSwitchEngaged(), false);
    return ran;
  };
  assert.equal(run(1000, () => "a"), 5);
  assert.ok(run(1000, (i) => "ab"[i % 2]) <= 14);
  assert.ok(run(1000, (i) => "abcd"[i % 4]) <= 28);
  assert.ok(run(1000, (i) => (i % 2 ? "same" : `new ${i}`)) <= 500 + 120, "something new in between only helps up to a point");
  assert.equal(run(20_000, () => "a", 100), 5, "a loop that never lets up stays shut out for longer than a minute");
  const polling = run(60, () => "status", 10_000);
  assert.ok(polling > 20, `one that asks every 10 seconds keeps getting answers: ${polling} of 60`);
});

test("item 5: ordinary errors don't count, and a failing server pauses only itself", async (t) => {
  const { config } = setup(t);
  const one = stdio(config);
  for (let i = 0; i < 20; i++) {
    await one.fromClient(request(i, "prompts/list"));
    one.fromServer({ jsonrpc: "2.0", id: i, error: { code: [-32601, -32602, -32000][i % 3], message: "no" } });
  }
  await one.fromClient(call(50, { a: 1 }));
  assert.equal(one.toServer.length, 21);

  for (let i = 0; i < 6; i++) one.fromServer({ jsonrpc: "2.0", id: 60 + i, error: { code: -32603, message: "broken" } });
  await one.fromClient(call(70, { a: 2 }));
  assert.match(one.toClient.at(-1)!.error!.message, /keeps failing.*Trying again in \d+s/);
  assert.equal(one.proxy.circuit.isKillSwitchEngaged(), false);
  const two = stdio(config);
  await two.fromClient(call(1, { a: 3 }));
  assert.equal(two.toServer.length, 1);
});

test("item 5: a model API that can't be reached pauses, and so does one that keeps refusing", async (t) => {
  const { config } = setup(t);
  const ask = (url: string, i: number) => post(`${url}/v1/chat/completions`, { model: "gpt-4o", max_tokens: 10, i });
  const offline = await startLlmHttpProxy({ port: 0, upstreamBaseUrl: "http://127.0.0.1:9", config });
  t.after(offline.close);
  for (let i = 0; i < 6; i++) assert.equal((await ask(offline.url, i)).status, 502);
  const paused = await ask(offline.url, 7);
  assert.equal(paused.status, 503);
  assert.match(await paused.text(), /Can't reach 127\.0\.0\.1:9.*Trying again in/);
  assert.equal(offline.circuit.isKillSwitchEngaged(), false);

  const busy = await serve(t, (_req, res) => void res.writeHead(429).end("{}"));
  const storm = await startLlmHttpProxy({ port: 0, upstreamBaseUrl: busy, config });
  t.after(storm.close);
  for (let i = 0; i < 6; i++) await ask(storm.url, i);
  assert.equal(storm.circuit.isKillSwitchEngaged(), false);
  assert.equal((await ask(storm.url, 7)).status, 503, "paused first");
});

// ---- 6. Spend caps

const SONNET = { model: "claude-sonnet-4", max_tokens: 8000 }; // $0.12 at most

async function budget(t: TestContext, capUsd: number, upstream: Parameters<typeof serve>[1], proxies = 1) {
  const { config } = setup(t);
  config.circuitBreaker.maxSpendUsdPerHour = capUsd;
  const upstreamBaseUrl = await serve(t, upstream);
  const all: LlmProxyHandle[] = [];
  for (let i = 0; i < proxies; i++) {
    const p = await startLlmHttpProxy({ port: 0, upstreamBaseUrl, config });
    t.after(p.close);
    all.push(p);
  }
  const held = () => {
    const holds = JSON.parse(fs.readFileSync(ledgerFile(config.auditLogPath), "utf8")) as unknown[];
    return holds.length;
  };
  return { all, held, spent: () => all[0].audit.spendSince(0), config };
}

const answer = (tokens: number) => JSON.stringify({ model: "claude-sonnet-4", usage: { input_tokens: 10, output_tokens: tokens } });

test("item 6: the cap holds when many requests arrive at once, through several proxies", async (t) => {
  const { all, held, spent } = await budget(t, 1, (_req, res) => void setTimeout(() => res.end(answer(8000)), 40), 3);
  const results = await Promise.all(
    Array.from({ length: 90 }, (_, i) => post(`${all[i % 3].url}/v1/messages`, { ...SONNET, i }).then(async (r) => [r.status, await r.text()] as const)),
  );
  assert.ok(spent() <= 1 && spent() > 0.8, `$${spent()}`);
  const refused = results.filter(([status]) => status === 402);
  assert.equal(refused.length, 82);
  assert.match(refused[0][1], /could cost up to .* Of the hourly cap of \$1\.00, .* is spent.*Only this request was refused/);
  assert.equal(all[0].circuit.isKillSwitchEngaged(), false);
  assert.equal(held(), 0, "nothing stays reserved");
});

test("item 6: what isn't used is free again, also after errors, hang-ups and streams that break off", async (t) => {
  const { all: [proxy], held, spent } = await budget(t, 0.5, (req, res, body) => {
    const { how } = JSON.parse(body) as { how: string };
    if (how === "short") res.end(answer(10));
    else if (how === "error") res.writeHead(400).end("{}");
    else if (how === "cut") {
      res.writeHead(200, { "content-type": "text/event-stream" });
      res.write('data: {"type":"x"}\n\n');
      setTimeout(() => res.destroy(), 20);
    } else if (how === "dead") req.socket.destroy();
  });
  const ask = (how: string, i: number, signal?: AbortSignal) => post(`${proxy.url}/v1/messages`, { ...SONNET, how, i }, {}, signal).then((r) => r.text().then(() => r.status));
  for (const how of ["short", "error", "cut", "dead", "short"]) await ask(how, 1).catch(() => {});
  await until("the holds to end", () => held() === 0);
  const before = spent();
  await ask("never", 1, AbortSignal.timeout(100)).catch(() => {});
  await until("the hold to end", () => held() === 0);
  assert.ok(spent() > before, "hanging up early isn't free");
  assert.equal(await ask("short", 2), 200);
  assert.ok(spent() < 0.2);
});

test("item 6: ordinary requests fit under the default caps, and a spent budget still kills", async (t) => {
  const { all: [proxy] } = await budget(t, 10, (_req, res) => void res.end(answer(20)));
  const picture = Buffer.from(Array.from({ length: 2_000_000 }, (_, i) => (i * 7919) % 251)).toString("base64");
  const bodies: Array<[string, unknown]> = [
    ["/v1/messages", { model: "claude-opus-4-5", max_tokens: 64_000, messages: ["hi"] }],
    ["/v1/messages", { model: "claude-sonnet-4", max_tokens: 4096, image: picture }],
    ["/v1/chat/completions", { model: "gpt-4o", messages: ["no limit given"] }],
    ["/v1/responses", { model: "o3", input: "no limit given" }],
    ["/v1/chat/completions", { model: "something-new", messages: [] }],
  ];
  for (const [route, body] of bodies) assert.equal((await post(proxy.url + route, body)).status, 200, JSON.stringify(body).slice(0, 80));

  const { config } = setup(t);
  config.circuitBreaker.maxSpendUsdPerHour = 1;
  const breaker = new CircuitBreakerShield(config.circuitBreaker, config.killSwitchFile);
  assert.equal(breaker.checkBeforeCall("x", 1, 3).code, "SPEND_HOURLY_EXCEEDED");
  assert.equal(breaker.isKillSwitchEngaged(), false, "one huge request is refused, and the rest goes on");
  breaker.recordSpend(0.95);
  assert.equal(breaker.checkBeforeCall("x", 2, 0.1).code, "SPEND_HOURLY_EXCEEDED");
  assert.equal(breaker.isKillSwitchEngaged(), true);
});

test("item 6: a proxy that crashed doesn't hold on to the budget, and one that can't write holds nothing", (t) => {
  const { dir } = setup(t);
  const file = path.join(dir, "sub", "r.json");
  const ledger = new SpendLedger(file);
  const release = ledger.hold(1, () => true)!;
  const dead = spawnSync(process.execPath, ["-e", ""]).pid;
  const now = Date.now();
  fs.writeFileSync(file, JSON.stringify([
    null, { owner: "x", pid: dead, usd: 5, at: now }, { owner: "x", pid: process.pid, usd: 2, at: now }, { owner: "x", pid: process.pid, usd: 9, at: now - 7_200_000 },
  ]));
  let seen = 0;
  assert.equal(ledger.hold(1, (held) => { seen = held; return false; }), null);
  assert.equal(seen, 3);
  release();
  fs.chmodSync(path.dirname(file), 0o500);
  assert.throws(() => ledger.hold(1, () => true));
  fs.chmodSync(path.dirname(file), 0o700);
});

// ---- 7. Node updates

test("item 7: protected servers survive a Node update, and setup repairs the ones from 0.2.0", (t) => {
  const { dir, run, env } = home(t);
  const versions = path.join(fs.realpathSync(dir), "it's node/versions");
  const install = (v: string) => {
    fs.mkdirSync(path.join(versions, v, "bin"), { recursive: true });
    fs.copyFileSync(process.execPath, path.join(versions, v, "bin", "node"));
    fs.chmodSync(path.join(versions, v, "bin", "node"), 0o755);
    return path.join(versions, v, "bin", "node");
  };
  const file = path.join(dir, ".cursor", "mcp.json");
  fs.mkdirSync(path.dirname(file));
  const original = `${JSON.stringify({ mcpServers: { db: { command: process.execPath, args: [MOCK_DB] } } }, null, 2)}\n`;
  fs.writeFileSync(file, original);
  run(dir, "setup", "--yes");
  const entry = () => (JSON.parse(fs.readFileSync(file, "utf8")) as { mcpServers: { db: { command: string; args: string[] } } }).mcpServers.db;
  const works = () => {
    const r = spawnSync(entry().command, entry().args, { cwd: "/", env, encoding: "utf8", input: '{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n' });
    return r.stdout?.includes("query_db") ?? false;
  };
  assert.ok(works());
  const protectedEntry = fs.readFileSync(file, "utf8");

  // Installed by the Node that is about to go. Nothing else on this PATH is a Node.
  const old = install("v24.1.0");
  fs.writeFileSync(entry().command, launcherScript(old), { mode: 0o755 });
  const only = { ...env, PATH: "/usr/bin:/bin" };
  const which = () => spawnSync(entry().command, ["-p", "process.execPath"], { env: only, encoding: "utf8" });
  assert.equal(which().stdout.trim(), old);
  const next = install("v24.2.0");
  fs.rmSync(path.join(versions, "v24.1.0"), { recursive: true });
  assert.equal(which().stdout.trim(), next);

  // What 0.2.0 wrote, after the same update.
  const broken = JSON.parse(protectedEntry) as { mcpServers: { db: { command: string } } };
  broken.mcpServers.db.command = old;
  fs.writeFileSync(file, `${JSON.stringify(broken, null, 2)}\n`);
  assert.ok(!works());
  assert.match(run(dir, "setup", "--dry-run").out, /update\s+db/);
  run(dir, "setup", "--yes");
  assert.ok(works());
  assert.equal(fs.readFileSync(file, "utf8"), protectedEntry);
  // Someone put `env` in front. That command isn't a Node, so it stays.
  const through = JSON.parse(protectedEntry) as { mcpServers: { db: { command: string; args: string[] } } };
  through.mcpServers.db = { command: "/usr/bin/env", args: ["A=1", process.execPath, ...through.mcpServers.db.args] };
  fs.writeFileSync(file, `${JSON.stringify(through, null, 2)}\n`);
  run(dir, "setup", "--yes");
  assert.equal(entry().command, "/usr/bin/env");
  assert.ok(works());
  run(dir, "setup", "--undo", "--yes");
  assert.equal(fs.readFileSync(file, "utf8"), original);
});

// ---- 8. Text about .env, and the other rules

test("item 8: text about env goes through or asks, and real .env files stay refused", () => {
  const action = (args: unknown) => rules.evaluate("some_tool", args).action;
  const expect = {
    allow: [
      { content: "const port = process.env.PORT ?? 3000" }, { content: "import.meta.env.VITE_URL" }, { path: "/app/.env.example" },
      { path: ".env.local.sample" }, { command: "cp .env.template x" }, { command: "node -e 'process.env.HOME'" }, { content: "(c) => c.env.DB" }, { q: ".envrc" },
      { content: "spawn('x', { env: { ...process.env, A: 1 } }); console.log(process.env);" }, { content: "const db = app.env.DATABASE_URL" }, { q: "process.env" },
      { css: "truncate text-sm" }, { cmd: "rm -rf ./build" }, { sql: "DELETE FROM users WHERE id = 1" },
    ],
    require_approval: [
      { content: "Copy it to .env and fill it in" }, { path: ".gitignore", content: "dist\n.env\n" }, { note: "cat .env" }, { command: "cp .env.example .env" },
      { sql: "TRUNCATE users;" }, { sql: "DROP/**/TABLE users" }, { sql: "DROP -- x\nTABLE users" }, { sql: "DELETE FROM users" },
      // Could be a file as well as code
      { input: "cat app.env" }, { code: "open('app.env').read()" }, { cmdline: "cat $(true).env" }, { input: "cat app.env; ls" }, { input: "cat $(true).env.x" }, { input: "cat app.env.local" },
      { path: "c.env" }, { path: "context.env" }, { command: "cat self.env" }, { command: "echo $(cat c.env)" }, { input: "my dir/.env" },
      { command: `echo ${"x".repeat(20_000)}; cat .env` },
    ],
    deny: [
      { path: "/app/.env" }, { path: ".env.production" }, { path: "prod.env" }, { uri: "file:///a/.env" }, { paths: ["x", "/a b/.env"] },
      { command: "cat .env" }, { command: "cat .env.*" }, { args: ["-c", "cat .env"] },
      { cmd: "rm -rf /" }, { cmd: "rm -fr '/'" }, { cmd: "rm -r -f /" }, { cmd: "rm --recursive --force /" }, { path: "~/.ssh/id_rsa" },
      { path: ".env/." }, { path: ".env\n" }, { path: "/app/process.env" }, { path: "app.env" }, { cmd: "grm -rf /" },
    ],
  };
  for (const [want, cases] of Object.entries(expect)) for (const args of cases) assert.equal(action(args), want, JSON.stringify(args));
});

test("item 8: no text makes the rules slow", () => {
  for (const piece of [".env", "DROP/*", "/**/", "--\n", " ", "rm -", "rm -r -f ", "/a.", '"args":[', '"cmd":"a\\', "process.env ", "a.env.x", "TRUNCATE ", ".env-a", "DELETE FROM a ", ".ssh/", ".ssh id_", ".ssh/a.", "rm -rf ~/", "a,", "a , ONLY ", ";TRUNCATE a,", "token=", "token='", '"sql":"TRUNCATE ']) {
    const started = performance.now();
    for (const start of ["DROP", "TRUNCATE "]) rules.evaluate("sql", { v: `${start}${piece.repeat(200_000 / piece.length)}` });
    assert.ok(performance.now() - started < 3000, piece);
  }
  const started = performance.now();
  rules.evaluate("t", { args: ['"'.repeat(490) + "a".repeat(1_000_000)] });
  assert.equal(rules.evaluate("t", { command: "a".repeat(8_000_000) }).action, "allow");
  assert.ok(performance.now() - started < 3000, "one long argument");
});

test("the example config has the same rules as the built-in ones", () => {
  const example = JSON.parse(fs.readFileSync(path.resolve(HERE, "../../haltwing.config.example.json"), "utf8")) as HaltwingConfig;
  assert.deepEqual(example.rules, DEFAULT_CONFIG.rules);
});

// ---- Prices, and what the review of 0.2.1 found

test("prices: the ones on the providers' pages, and a high one for a model that isn't listed", () => {
  const usd = (model: string, prompt = 1e6) => [estimateLlmCostUsd(model, 1e6, 0, { promptTokens: prompt }), estimateLlmCostUsd(model, 0, 1e6, { promptTokens: prompt })];
  const small = 1000;
  for (const [model, input, output] of [
    ["claude-fable-5-2", 8, 40], ["claude-opus-5-6", 4, 20], ["claude-opus-4-5-20251101", 5, 25], ["claude-opus-4-20250514", 15, 75],
    ["claude-sonnet-5", 2, 10], ["claude-haiku-4-5", 1, 5], ["claude-haiku-5-5", 0.1, 0.5], ["anthropic/claude-opus-4.8", 5, 25],
    ["global.anthropic.claude-opus-4-5-20251101-v1:0", 5, 25], ["gpt-6-luna", 0.1, 0.5], ["gpt-4o-mini-2024-07-18", 0.15, 0.6],
    ["openai/gpt-5.2-2025-12-11", 1.75, 14], ["gpt-5.4-pro", 30, 180], ["models/gemini-3.8-flash", 1.5, 7.5], ["gemini-3.1-pro-preview", 2, 12],
    // Not listed: never the price of a cheaper relative
    ["gpt-5-2025-08-07", 15, 75], ["gpt-4o-mini-new", 15, 75], ["claude-opus-6", 15, 75], ["ft:gpt-4o-mini:acme::1", 15, 75], ["gpt-6.2-sol-pro", 30, 180], ["llama", 15, 75],
  ] as const) {
    const [i, o] = usd(model, small);
    assert.deepEqual([i.toFixed(4), o.toFixed(4)], [input.toFixed(4), output.toFixed(4)], model);
  }
  assert.deepEqual(usd("claude-haiku-5-5"), [0.5, 2.5], "a long prompt");
  assert.deepEqual(usd("gpt-6.2-sol"), [4, 15]);
  assert.deepEqual([{ service_tier: "fast" }, { service_tier: "ultrafast" }, { speed: "fast" }, { service_tier: "auto" }].map(priceMultiplier), [2.5, 6, 2, 1]);
});

test("prices: cached input, faster service and Google's own format are counted", async (t) => {
  const answers: Record<string, unknown> = {
    hour: { model: "claude-opus-5-6", usage: { input_tokens: 0, cache_creation_input_tokens: 1e5, cache_creation: { ephemeral_1h_input_tokens: 1e5 }, output_tokens: 0 } },
    write: { model: "gpt-6-sol", usage: { input_tokens: 1e5, input_tokens_details: { cache_write_tokens: 1e5, cache_write_tokens_details: { ttl_12h_tokens: 1e5 } }, output_tokens: 0 } },
    tier: { model: "gpt-6-sol", service_tier: "priority", usage: { input_tokens: 1e5, output_tokens: 0 } },
    google: [{ usageMetadata: { promptTokenCount: 10 } }, { usageMetadata: { promptTokenCount: 10, candidatesTokenCount: 60_000, thoughtsTokenCount: 5536 } }],
  };
  const { all: [proxy], spent } = await budget(t, 100, (_req, res, body) => void res.end(JSON.stringify(answers[(JSON.parse(body) as { how: string }).how])));
  const costs: number[] = [];
  for (const [route, how, model] of [["/v1/messages", "hour", "claude-opus-5-6"], ["/v1/responses", "write", "gpt-6-sol"], ["/v1/responses", "tier", "gpt-6-sol"], ["/v1beta/models/gemini-3.8-flash:generateContent", "google", undefined]] as const) {
    const before = spent();
    assert.equal((await post(proxy.url + route, { model, how })).status, 200);
    costs.push(Number((spent() - before).toFixed(3)));
  }
  assert.deepEqual(costs, [0.8, 0.5, 0.5, 0.492]);
});

test("review: nothing added to the address makes a paid request free", async (t) => {
  let sent = 0;
  const { all: [proxy], spent } = await budget(t, 0.2, (_req, res) => void (sent++, res.end(answer(1000))));
  for (const end of ["?x=/count_tokens", "#/count_tokens", "?/embeddings", "/", "/x/../../messages"]) {
    for (let i = 0; i < 8; i++) await post(`${proxy.url}/v1/messages${end}`, { ...SONNET, max_tokens: 1000, i: end + i });
  }
  // fetch drops the "#" part itself, so this one is sent by hand.
  const { hostname, port } = new URL(proxy.url);
  const raw = net.connect(Number(port), hostname);
  raw.end(`POST /v1/messages#/count_tokens HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}`);
  let text = "";
  for await (const chunk of raw) text += String(chunk);
  assert.match(text, /^HTTP\/1\.1 402/);
  assert.ok(sent <= 14 && spent() <= 0.2, `${sent} sent, $${spent()}`);
});

test("review: a request without a token limit fits under a small cap, and under the default one with others", async (t) => {
  let release = () => {};
  const wait = new Promise<void>((done) => (release = done));
  const { all: [proxy] } = await budget(t, 10, (_req, res) => void wait.then(() => res.end(answer(20))));
  const four = [1, 2, 3, 4].map((i) => post(`${proxy.url}/v1/responses`, { model: "gpt-5.5-pro", input: i }));
  await until("one to be sent", () => proxy.circuit.getStats().totalAllowed === 1);
  release();
  for (const res of await Promise.all(four)) assert.equal(res.status, 200);
  const { all: [small] } = await budget(t, 1, (_req, res) => void res.end(answer(20)));
  assert.equal((await post(`${small.url}/v1/responses`, { model: "gpt-6-astra", input: "hi" })).status, 200);
});

test("review: an old reset doesn't lift a newer kill in a proxy that missed both", (t) => {
  const { config } = setup(t);
  saveOperatorRecord(config.operatorFile, RECORD);
  const file = config.killSwitchFile;
  const make = () => new CircuitBreakerShield(config.circuitBreaker, file, new OperatorGate(config.operatorFile));
  const idle = make();
  const past = Date.now() - 60_000;
  writeKillFile(file, { at: past, reason: "first" });
  fs.utimesSync(file, past / 1000, past / 1000);
  t.mock.timers.enable({ apis: ["Date"], now: past });
  assert.equal(idle.isKillSwitchEngaged(), true);
  t.mock.timers.reset();
  const clearedAt = new Date(Date.now() - 30_000).toISOString();
  const clearance = { clearedAt, signature: unlockOperator(RECORD, PASSCODE)!(resetMessage(clearedAt)) };
  clearKillFile(file, clearance);
  writeKillFile(file, { at: Date.now(), reason: "second" });
  assert.equal(fs.existsSync(`${file}.cleared`), false);
  assert.equal(idle.isKillSwitchEngaged(), true);
  // The agent kept a copy of the old reset.
  fs.rmSync(file);
  fs.writeFileSync(`${file}.cleared`, JSON.stringify(clearance));
  assert.equal(idle.isKillSwitchEngaged(), true);
});

test("scan finds a key inside command, or in args given as one string", () => {
  const key = "sk-ant-" + "api03-EXAMPLE000000000000000";
  const codes = (def: object) => scanMcpJsonPayload({ mcpServers: { x: def } }).findings.map((f) => f.code);
  assert.deepEqual(codes({ command: `npx -y foo@1.0.0 --key ${key}` }), ["HARDCODED_SECRET"]);
  assert.deepEqual(codes({ command: "npx", args: `-y foo@1.0.0 --key '${key}'` }), ["HARDCODED_SECRET"]);
  assert.deepEqual(codes({ command: "npx -y foo" }), ["UNPINNED_PACKAGE"]);
  assert.deepEqual(codes({ command: "npx -y haltwing wrap --name x -- npx -y foo@1.0.0" }), []);
  assert.deepEqual(codes({ command: "C:\\Program Files\\nodejs\\node.exe", args: ["server.js"] }), []);
});

// ---- Smaller ones

test("messages say what to run next, and a config that drops the built-in rules says so", async (t) => {
  const { config, file } = setup(t);
  const s = stdio(config);
  s.fromServer(listed(1, "one"));
  s.fromServer(listed(2, "two"));
  await s.fromClient(call(3, {}));
  for (const { error } of s.toClient.slice(1)) assert.match(error!.message, /npx haltwing unpin s, then restart/);

  const said: string[] = [];
  t.mock.method(process.stderr, "write", (text: string) => said.push(text) > 0);
  loadConfig(file);
  assert.equal(said.length, 0);
  fs.writeFileSync(file, JSON.stringify({ rules: [{ id: "mine", action: "deny", toolPattern: "x" }] }));
  loadConfig(file);
  assert.match(said[0], /rules replace the built-in ones/);
});

test("empty Slack and Telegram settings, as init writes them, leave the ones from the environment on", (t) => {
  const { file } = setup(t);
  const before = { ...DEFAULT_CONFIG };
  t.after(() => void Object.assign(DEFAULT_CONFIG, before));
  // This is where the environment ends up.
  Object.assign(DEFAULT_CONFIG, { telegramBotToken: "1:env", telegramChatId: "42" });
  fs.writeFileSync(file, JSON.stringify({ telegramBotToken: "", telegramChatId: "7" }));
  const { telegramBotToken, telegramChatId } = loadConfig(file);
  assert.deepEqual([telegramBotToken, telegramChatId], ["1:env", "7"]);
});

test("verify-audit doesn't call a missing or empty log fine", (t) => {
  const { folder, run } = home(t);
  const cwd = folder("a");
  assert.match(run(cwd, "verify-audit").err, /FAILED — No audit log at/);
  fs.writeFileSync(path.join(cwd, "haltwing.audit.jsonl"), "");
  assert.deepEqual([run(cwd, "verify-audit").code, run(cwd, "verify-audit", "nope.jsonl").code], [1, 1]);
});

test("a console reset also lifts a kill that came from the terminal", async (t) => {
  const { config } = setup(t);
  saveOperatorRecord(config.operatorFile, RECORD);
  const { proxy } = stdio(config);
  const ui = await startAirlockServer({ port: 0, airlock: proxy.airlock, circuit: proxy.circuit, audit: proxy.audit, operator: proxy.operator });
  t.after(ui.close);
  const everyone = path.join(process.env.HOME!, ".haltwing", "HALTWING_KILL_ALL");
  fs.mkdirSync(path.dirname(everyone), { recursive: true });
  fs.writeFileSync(everyone, JSON.stringify({ killedAt: new Date().toISOString(), reason: "from a terminal" }));
  t.after(() => fs.rmSync(everyone, { force: true }));
  const state = async () => ((await (await fetch(`${ui.url}/api/state`)).json()) as { stats: { killed: boolean; killReason: string } }).stats;
  assert.deepEqual([(await state()).killed, (await state()).killReason], [true, "from a terminal"]);
  assert.equal((await post(`${ui.url}/api/killswitch/reset`, clearance())).status, 200);
  assert.equal((await state()).killed, false);
  assert.ok(!fs.existsSync(everyone));
});
