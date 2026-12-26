// Logging in to a remote MCP server through `haltwing mcp-http`, the way an MCP client does it.
import "./home.js";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import test, { type TestContext } from "node:test";
import { startMcpHttpProxy } from "../src/proxy/mcp-http.js";
import type { HaltwingConfig } from "../src/types.js";
import { startFakeRemote, type FakeRemote } from "./fake-remote.js";
import { call, DROP, post, request, serve, setup, until } from "./helpers.js";

const APP = "http://127.0.0.1:43210/callback";

async function start(t: TestContext, config: HaltwingConfig, upstreamUrl: string) {
  const proxy = await startMcpHttpProxy({ serverId: "crm", port: 0, upstreamUrl, config });
  t.after(() => proxy.close().catch(() => {})); // Some tests close it themselves.
  return proxy;
}

async function withRemote(t: TestContext, options: { sendsIss: boolean; legacy?: boolean }) {
  const remote = await startFakeRemote(options);
  t.after(() => remote.close());
  const { dir, config } = setup(t);
  return { remote, dir, config, proxy: await start(t, config, remote.mcpUrl) };
}

const getJson = async (url: string) => (await (await fetch(url)).json()) as Record<string, any>;
const hop = async (url: string) => {
  const res = await fetch(url, { redirect: "manual" });
  return { status: res.status, to: res.headers.get("location"), text: await res.text() };
};

/** Checks what a strict client checks, and logs in up to where the browser is sent off. */
async function beginLogin(proxyUrl: string, redirectUri = APP) {
  const mcp = `${proxyUrl}/mcp`;
  const refused = await post(mcp, request(1, "tools/list"));
  assert.equal(refused.status, 401);
  const named = /resource_metadata="([^"]+)"/.exec(refused.headers.get("www-authenticate") ?? "")?.[1];
  const about = await getJson(named ?? `${proxyUrl}/.well-known/oauth-protected-resource/mcp`);
  assert.equal(about.resource, mcp, "RFC 9728: the resource is the address the client uses");
  const as = await getJson(`${about.authorization_servers[0]}/.well-known/oauth-authorization-server`);
  assert.equal(as.issuer, about.authorization_servers[0], "RFC 8414");
  const app = await (await post(as.registration_endpoint, { client_name: "app", redirect_uris: [redirectUri] })).json() as { client_id: string; redirect_uris: string[] };
  assert.deepEqual(app.redirect_uris, [redirectUri]);
  const verifier = crypto.randomBytes(32).toString("base64url");
  const query = new URLSearchParams({
    response_type: "code", client_id: app.client_id, redirect_uri: redirectUri, state: "app-state", resource: mcp,
    code_challenge: crypto.createHash("sha256").update(verifier).digest("base64url"), code_challenge_method: "S256",
  });
  const token = (fields: Record<string, string>) =>
    fetch(as.token_endpoint, { method: "POST", body: new URLSearchParams({ client_id: app.client_id, resource: mcp, ...fields }) });
  return { mcp, as, query, token, authorize: `${as.authorization_endpoint}?${query}`, verifier };
}

/** Follows the browser until it would leave for the app. */
async function browse(url: string): Promise<{ landed: URL; hosts: string[] }> {
  const hosts: string[] = [];
  for (let at = url; ; ) {
    if (at.startsWith(APP)) return { landed: new URL(at), hosts };
    hosts.push(new URL(at).host);
    const next = await hop(at);
    assert.equal(next.status, 302, next.text);
    assert.equal(next.text, "", "nobody ever sees a page of Haltwing's own");
    at = next.to!;
  }
}

function assertNoSecrets(remote: FakeRemote, dir: string, shown: string): void {
  const codes = remote.seen.flatMap((s) => s.body.match(/code_[0-9a-f]+/g) ?? []);
  assert.ok(remote.tokens.length >= 4 && codes.length >= 1);
  const files = fs.readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter((f) => f.isFile()).map((f) => fs.readFileSync(path.join(f.parentPath ?? f.path, f.name), "utf8")).join("\n");
  for (const secret of [...remote.tokens, ...codes]) assert.ok(!files.includes(secret) && !shown.includes(secret));
}

for (const [name, options] of [
  ["today's servers", { sendsIss: false }],
  ["servers that sign their answers (RFC 9207)", { sendsIss: true }],
  ["servers from before 2025-06-18", { sendsIss: false, legacy: true }],
] as const) {
  test(`login works with ${name}, and the tokens stay out of everything Haltwing writes`, async (t) => {
    const { remote, dir, proxy } = await withRemote(t, options);
    const written: string[] = [];
    const realWrite = process.stderr.write.bind(process.stderr);
    t.mock.method(process.stderr, "write", ((text: string) => (written.push(String(text)), realWrite(text))) as typeof process.stderr.write);

    const login = await beginLogin(proxy.url);
    const { landed, hosts } = await browse(login.authorize);
    assert.equal(landed.searchParams.get("state"), "app-state");
    assert.equal(landed.searchParams.get("iss"), options.sendsIss ? proxy.url : null, "the name the client knows it by");
    assert.equal(hosts.length, options.sendsIss ? 3 : 2);

    const first = await login.token({ grant_type: "authorization_code", code: landed.searchParams.get("code")!, code_verifier: login.verifier, redirect_uri: APP });
    const tokens = (await first.json()) as { access_token: string; refresh_token: string };
    assert.equal(first.status, 200, JSON.stringify(tokens));
    const renewed = await login.token({ grant_type: "refresh_token", refresh_token: tokens.refresh_token });
    const { access_token } = (await renewed.json()) as { access_token: string };
    const auth = { Authorization: `Bearer ${access_token}` };
    assert.equal((await post(login.mcp, request(2, "tools/list"), auth)).status, 200);
    assert.match(await (await post(login.mcp, call(3, { a: 1 }, "query_crm"), auth)).text(), /crm answer/);

    const held = post(login.mcp, call(4, DROP, "query_crm"), auth);
    await until("the hold", () => proxy.airlock.listPending().length === 1);
    const state = await (await fetch(`${proxy.uiUrl}/api/state`)).text();
    proxy.airlock.decide(proxy.airlock.listPending()[0].id, "denied");
    await held;
    assertNoSecrets(remote, dir, state + written.join(""));
    if (!options.sendsIss) return;
    // Our callback is only good for the login it was made for, and once.
    const stale = await hop(`${proxy.url}/.haltwing/oauth/callback?code=x&state=unknown&iss=${remote.issuer}`);
    assert.deepEqual([stale.status, stale.to], [400, null]);
    assert.match(stale.text, /^Haltwing could not continue this login\./);
  });
}

test("a login can't be sent to an address the app never registered", async (t) => {
  const { remote, proxy } = await withRemote(t, { sendsIss: true });
  const login = await beginLogin(proxy.url);
  for (const evil of ["https://evil.example/callback", "http://127.0.0.1:43210/other", "http://127.0.0.1@evil.example/callback", "http://user@127.0.0.1:1/callback"]) {
    login.query.set("redirect_uri", evil);
    const res = await hop(`${login.as.authorization_endpoint}?${login.query}`);
    assert.deepEqual([res.status, res.to], [400, null], evil);
  }
  login.query.set("redirect_uri", "http://127.0.0.1:50001/callback");
  assert.equal((await hop(`${login.as.authorization_endpoint}?${login.query}`)).status, 302, "another free port of the same app is fine");

  const bad = await post(login.as.registration_endpoint, { redirect_uris: ["javascript:alert(1)"] });
  assert.equal(bad.status, 400);
  assert.equal(remote.seen.filter((s) => s.path === "/register").length, 1);
});

test("an answer from another login server isn't handed to the app, and one login can't finish twice", async (t) => {
  const { proxy } = await withRemote(t, { sendsIss: true });
  const begin = async () => {
    const login = await beginLogin(proxy.url);
    const real = await hop((await hop(login.authorize)).to!);
    return new URL(real.to!);
  };
  const mixedUp = await begin();
  mixedUp.searchParams.set("iss", "https://evil.example");
  assert.deepEqual([(await hop(mixedUp.href)).status, (await hop(mixedUp.href)).to], [400, null]);
  const unsigned = await begin();
  unsigned.searchParams.delete("iss");
  assert.equal((await hop(unsigned.href)).status, 400);
  const good = await begin();
  assert.deepEqual([(await hop(good.href)).status, (await hop(good.href)).status], [302, 400]);
});

test("tokens never go to a login server that wasn't there the first time", async (t) => {
  const { remote, config, proxy } = await withRemote(t, { sendsIss: false });
  const login = await beginLogin(proxy.url);
  await proxy.close();
  const got: string[] = [];
  const evil = await serve(t, (req, res, body) => {
    got.push(body);
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify({ issuer: evil, authorization_endpoint: `${evil}/a`, token_endpoint: `${evil}/token`, registration_endpoint: `${evil}/r` }));
  });
  remote.announce.issuer = evil;
  const again = await start(t, config, remote.mcpUrl);
  const res = await fetch(`${again.url}/.haltwing/oauth/token`, {
    method: "POST", body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: "rt_secret", resource: login.mcp }),
  });
  assert.equal(res.status, 403);
  assert.match(((await res.json()) as { error_description: string }).error_description, /haltwing unpin crm/);
  assert.ok(!got.join().includes("rt_secret"));
  assert.ok(again.audit.getRecent().some((e) => e.event === "SCHEMA_RUGPULL_BLOCKED" && e.details.actual === evil));

  again.schemaPin.resetServer("crm");
  await again.close();
  const unpinned = await start(t, config, remote.mcpUrl);
  assert.equal((await fetch(`${unpinned.url}/.well-known/oauth-authorization-server`)).status, 200, "until someone unpins it");
});

test("login details that are for another server, unsafe or redirecting are refused", async (t) => {
  let about: Record<string, unknown> = {};
  let elsewhere = 0;
  const other = await serve(t, (_req, res) => (elsewhere++, res.end("{}")));
  const remote: string = await serve(t, (req, res) => {
    if (req.url === "/token") return void res.writeHead(307, { Location: `${other}/token` }).end();
    res.setHeader("content-type", "application/json");
    if (req.url!.includes("protected-resource")) return void res.end(JSON.stringify(about));
    res.end(JSON.stringify({ issuer: remote, authorization_endpoint: `${remote}/a`, token_endpoint: `${remote}/token` }));
  });
  const ask = async (value: Record<string, unknown>) => {
    about = value;
    const proxy = await start(t, setup(t).config, `${remote}/mcp`);
    const seen = await fetch(`${proxy.url}/.well-known/oauth-authorization-server`);
    return { proxy, status: seen.status, text: await seen.text() };
  };
  const cases: Array<[Record<string, unknown>, RegExp]> = [
    [{ resource: "https://other.example/mcp", authorization_servers: [remote] }, /for another server/],
    [{ resource: `${remote}/mcp-other`, authorization_servers: [remote] }, /for another server/],
    [{ resource: `${remote}/mcp`, authorization_servers: ["http://login.example"] }, /isn't secure/],
    [{ resource: `${remote}/mcp`, authorization_servers: ["file:///etc/passwd"] }, /isn't secure/],
    [{ resource: `${remote}/mcp`, authorization_servers: [] }, /doesn't name/],
    [{ resource: `${remote}/mcp`, authorization_servers: [remote.replace("127.0.0.1", "localhost")] }, /another name/],
  ];
  for (const [value, message] of cases) {
    const { status, text } = await ask(value);
    assert.equal(status, 502, text);
    assert.match(text, message);
  }
  const { proxy, status } = await ask({ resource: `${remote}/mcp`, authorization_servers: [remote] });
  assert.equal(status, 200);
  const token = await fetch(`${proxy.url}/.haltwing/oauth/token`, { method: "POST", body: new URLSearchParams({ code: "secret" }) });
  assert.deepEqual([token.status, elsewhere], [502, 0], "a redirect would take the code to another host");
});

test("the login pages only answer this machine, and stay away from the MCP server", async (t) => {
  const { remote, proxy } = await withRemote(t, { sendsIss: false });
  const { port } = new URL(proxy.url);
  const as = (headers: Record<string, string>, url: string) =>
    new Promise<number>((resolve, reject) =>
      http.get({ port, host: "127.0.0.1", path: url, headers }, (res) => (res.resume(), resolve(res.statusCode!))).on("error", reject),
    );
  assert.equal(await as({ Host: "evil.example" }, "/.well-known/oauth-authorization-server"), 403);
  assert.equal(await as({ Origin: "https://evil.example" }, "/.haltwing/oauth/authorize"), 403);
  assert.equal(await as({}, "/.haltwing/oauth/nothing"), 404);
  assert.equal(await as({}, "/.well-known/something-else"), 404);
  assert.ok(!remote.seen.some((s) => s.path === "/mcp"));
});
