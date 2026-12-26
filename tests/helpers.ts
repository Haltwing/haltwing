import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import type { TestContext } from "node:test";
import { DEFAULT_CONFIG } from "../src/config.js";
import { McpStdioProxy } from "../src/proxy/mcp-stdio.js";
import { setupKillFile, userKillFile } from "../src/shields/running.js";
import type { HaltwingConfig, JsonRpcRequest, JsonRpcResponse } from "../src/types.js";

/** A config whose files all live in a folder of their own. */
export function setup(t: TestContext, overrides: Partial<HaltwingConfig> = {}): { dir: string; config: HaltwingConfig; file: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "haltwing-stress-"));
  t.after(() => {
    fs.chmodSync(dir, 0o700);
    fs.rmSync(dir, { recursive: true, force: true });
    // A kill by a person stops everything of this user, so also the tests that follow.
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
  const file = path.join(dir, "config.json");
  fs.writeFileSync(file, JSON.stringify(config));
  return { dir, config, file };
}

export async function until<T>(what: string, probe: () => T | Promise<T>, ms = 5000): Promise<NonNullable<T>> {
  const end = performance.now() + ms;
  for (;;) {
    const value = await probe();
    if (value) return value as NonNullable<T>;
    if (performance.now() > end) throw new Error(`Timed out waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 10));
  }
}

export async function serve(t: TestContext, handler: (req: http.IncomingMessage, res: http.ServerResponse, body: string) => void): Promise<string> {
  const server = http.createServer(async (req, res) => {
    let body = "";
    for await (const chunk of req) body += String(chunk);
    handler(req, res, body);
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  t.after(() => {
    server.close();
    server.closeAllConnections();
  });
  return `http://127.0.0.1:${(server.address() as { port: number }).port}`;
}

export const request = (id: number, method: string, params?: Record<string, unknown>): JsonRpcRequest => ({ jsonrpc: "2.0", id, method, params });
export const call = (id: number, args: Record<string, unknown>, name = "q") => request(id, "tools/call", { name, arguments: args });
export const listed = (id: number, description: string, extra = {}): JsonRpcResponse => ({
  jsonrpc: "2.0", id, result: { tools: [{ name: "q", description, inputSchema: {} }], ...extra },
});
export const DROP = { sql: "DROP TABLE users;" };

export const post = (url: string, body: unknown, headers: Record<string, string> = {}, signal?: AbortSignal) =>
  fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body: typeof body === "string" ? body : JSON.stringify(body),
    signal: signal ?? AbortSignal.timeout(5000),
  });

/** A stdio proxy without a real server, that records what goes each way. */
export function stdio(config: HaltwingConfig) {
  const proxy = new McpStdioProxy({ serverId: "s", command: "x", args: [], config, enableAirlockUi: false, onLog: () => {} });
  const toServer: string[] = [];
  const toClient: JsonRpcResponse[] = [];
  return {
    proxy,
    toServer,
    toClient,
    fromClient: (msg: JsonRpcRequest) => proxy.handleClientMessage(msg, (p) => toServer.push(p), (r) => toClient.push(r)),
    fromServer: (msg: unknown) => proxy.handleServerMessage(msg as JsonRpcResponse, (r) => toClient.push(r)),
    heldId: () => proxy.airlock.listPending()[0]?.id,
  };
}
