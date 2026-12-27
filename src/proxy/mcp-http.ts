import http from "node:http";
import type { HaltwingConfig, JsonRpcRequest, JsonRpcResponse } from "../types.js";
import { duplicateKey } from "../util/json.js";
import { formatEvent, SseReader } from "../util/sse.js";
import { startAirlockServer, type AirlockServerHandle } from "./airlock-ui.js";
import { askedBy, Guard, isServerFailure, rpcError, type Asked } from "./guard.js";
import {
  closeServer, listenOnPort, parseClientMessage, readRequest, rejectForeignOrigin, safely, sendJson,
} from "./local-http.js";
import { peerDirectory, PeerRegistry } from "./peers.js";
import { RemoteLogin } from "./remote-login.js";
import type { Team } from "../team/rules.js";
import { hangUpSignal, readAll, requestUpstream, write, type UpstreamResponse } from "./upstream.js";

export interface McpHttpProxyHandle {
  server: http.Server;
  url: string;
  uiUrl?: string;
  audit: Guard["audit"];
  schemaPin: Guard["schemaPin"];
  circuit: Guard["circuit"];
  policy: Guard["policy"];
  airlock: Guard["airlock"];
  close: () => Promise<void>;
}

/** The only answer headers a client gets, besides the login challenge. */
const ANSWER_HEADERS = [
  "mcp-session-id", "mcp-protocol-version", "retry-after", "allow", "cache-control", "x-accel-buffering", "x-request-id",
];

/** The server might act on these instead of on the body that was checked. */
function headerMismatch(req: http.IncomingMessage, rpc: JsonRpcRequest): string | null {
  const method = req.headers["mcp-method"];
  if (method !== undefined && method !== rpc.method) return "Mcp-Method";
  const name = req.headers["mcp-name"];
  if (typeof name !== "string" || rpc.method !== "tools/call") return null;
  const encoded = /^=\?base64\?(.*)\?=$/.exec(name);
  return (encoded ? Buffer.from(encoded[1], "base64").toString("utf8") : name) === rpc.params?.name ? null : "Mcp-Name";
}

export async function startMcpHttpProxy(options: {
  serverId: string;
  port: number;
  upstreamUrl: string;
  config: HaltwingConfig;
  enableAirlockUi?: boolean;
  team?: Team | null;
}): Promise<McpHttpProxyHandle> {
  const { serverId, port, upstreamUrl, config, enableAirlockUi, team } = options;

  const guard = new Guard(serverId, config, (msg) => void process.stderr.write(`[haltwing] ${msg}\n`), team);
  const { audit, circuit, airlock, schemaPin } = guard;
  const login = new RemoteLogin({ serverId, upstreamUrl, pins: schemaPin, audit });
  /** Tool calls still being decided on, by session and request id. */
  const deciding = new Map<string, AbortController>();

  const handle = async (req: http.IncomingMessage, res: http.ServerResponse): Promise<void> => {
    if (rejectForeignOrigin(req, res)) return;
    const hungUp = hangUpSignal(res);
    const rawBody = await readRequest(req, res);
    if (!rawBody) return;
    if (await login.handle(req, res, rawBody)) return;

    let rpc: JsonRpcRequest | null = null;
    if (rawBody.length > 0) {
      const parsed = parseClientMessage(rawBody.toString("utf8"));
      if ("refusal" in parsed) return sendJson(res, 400, parsed.refusal);
      rpc = parsed.message;
      const mismatch = headerMismatch(req, rpc);
      if (mismatch) {
        return sendJson(res, 400, rpcError(rpc.id ?? null, -32600, `HALTWING BLOCKED: The ${mismatch} header doesn't match the message`));
      }
    }
    const id = rpc?.id ?? null;
    const callKey = (requestId: unknown) => JSON.stringify([req.headers["mcp-session-id"] ?? null, requestId ?? null]);

    if (rpc?.method === "tools/call") {
      const controller = new AbortController();
      hungUp.addEventListener("abort", () => controller.abort(), { once: true });
      deciding.set(callKey(id), controller);
      const verdict = await guard.admit(rpc, controller.signal);
      if (deciding.get(callKey(id)) === controller) deciding.delete(callKey(id));
      if (!verdict.allowed) {
        const cancelled = () => rpcError(id, -32600, "HALTWING: The client cancelled this call");
        if (!res.destroyed) sendJson(res, verdict.status, verdict.response ?? cancelled());
        return;
      }
    } else if (rpc?.method === "notifications/cancelled") {
      const held = deciding.get(callKey(rpc.params?.requestId));
      if (held) {
        // The server never saw that call, so there is nothing to tell it.
        held.abort();
        res.writeHead(202).end();
        return;
      }
    }

    try {
      const upstream = await requestUpstream({
        url: upstreamUrl,
        method: req.method ?? "POST",
        headers: req.headers,
        // What was checked, byte for byte. A body that isn't valid UTF-8 could otherwise differ.
        body: Buffer.from(rawBody.toString("utf8")),
        signal: hungUp,
      });
      if (isServerFailure(upstream.status)) guard.serverFailed(`HTTP ${upstream.status}`);
      await relay(req, res, upstream, rpc);
    } catch (err) {
      if (hungUp.aborted) return;
      guard.serverFailed("no connection");
      if (res.headersSent) return void res.destroy();
      sendJson(res, 502, rpcError(id, -32603, `HALTWING UPSTREAM ERROR: ${err instanceof Error ? err.message : String(err)}`));
    }
  };

  const relay = async (
    req: http.IncomingMessage,
    res: http.ServerResponse,
    upstream: UpstreamResponse,
    rpc: JsonRpcRequest | null,
  ): Promise<void> => {
    const contentType = upstream.headers["content-type"] ?? "application/json";
    const headers: http.OutgoingHttpHeaders = { "Content-Type": contentType };
    for (const name of ANSWER_HEADERS) if (upstream.headers[name]) headers[name] = upstream.headers[name];
    const challenge = upstream.headers["www-authenticate"];
    if (challenge) headers["WWW-Authenticate"] = login.localChallenge(challenge, req);

    const askedFor = (msg: JsonRpcResponse): Asked | undefined =>
      rpc?.id !== undefined && msg.id === rpc.id ? askedBy(rpc) : undefined;

    if (/^text\/event-stream\b/i.test(contentType) && upstream.status < 300) {
      res.writeHead(upstream.status, headers);
      res.flushHeaders();
      let out = "";
      const events = new SseReader((event) => {
        if (event.data === "") {
          out += formatEvent(event);
          return;
        }
        const checked = inspectText(event.data, askedFor);
        if (checked) out += formatEvent({ ...event, data: checked.text });
        else process.stderr.write(`[haltwing] "${serverId}" sent an event that isn't JSON, which was dropped\n`);
      });
      for await (const chunk of upstream.body as AsyncIterable<Buffer>) {
        events.push(chunk);
        if (out) await write(res, out);
        out = "";
      }
      events.end();
      res.end(out);
      return;
    }

    const body = await readAll(upstream.body);
    // Clients only read a message from a successful answer.
    if (upstream.status >= 300 || body.length === 0) {
      res.writeHead(upstream.status, headers).end(body);
      return;
    }
    const checked = inspectText(body.toString("utf8"), askedFor);
    if (!checked) {
      if (!rpc) return void res.writeHead(upstream.status, headers).end(body);
      return sendJson(res, 502, rpcError(rpc.id ?? null, -32603, "HALTWING BLOCKED: The server's answer isn't valid JSON"));
    }
    res.writeHead(checked.blocked ? 403 : upstream.status, checked.blocked ? { "Content-Type": "application/json" } : headers);
    res.end(checked.text);
  };

  /** Null if the text isn't JSON. */
  const inspectText = (
    text: string,
    askedFor: (msg: JsonRpcResponse) => Asked | undefined,
  ): { text: string; blocked: boolean } | null => {
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      return null;
    }
    let blocked = false;
    let hasToolList = false;
    const inspectOne = (part: unknown): unknown => {
      if (typeof part !== "object" || part === null) return part;
      const msg = part as JsonRpcResponse;
      hasToolList ||= Array.isArray((msg.result as { tools?: unknown } | undefined)?.tools);
      const checked = guard.inspect(msg, askedFor(msg));
      blocked ||= checked !== msg;
      return checked;
    };
    const result = Array.isArray(parsed) ? parsed.map(inspectOne) : inspectOne(parsed);
    const asItCame = !blocked && !hasToolList && duplicateKey(text) === null;
    return { text: asItCame ? text : JSON.stringify(result), blocked };
  };

  const server = http.createServer(safely(handle));
  const actualPort = await listenOnPort(server, port);
  let uiHandle: AirlockServerHandle | undefined;
  if (enableAirlockUi !== false) {
    try {
      uiHandle = await startAirlockServer({
        port: config.airlockPort,
        airlock,
        circuit,
        audit,
        operator: guard.operator,
        serverId,
        peers: new PeerRegistry(peerDirectory(config)),
        slackSigningSecret: config.slackSigningSecret,
        team,
      });
    } catch (err) {
      await closeServer(server);
      throw err;
    }
  }

  const stopWatching = circuit.watch();
  return {
    server,
    url: `http://127.0.0.1:${actualPort}`,
    uiUrl: uiHandle?.url,
    audit,
    schemaPin,
    circuit,
    policy: guard.policy,
    airlock,
    close: async () => {
      stopWatching();
      airlock.stop();
      if (uiHandle) await uiHandle.close();
      await closeServer(server);
    },
  };
}
