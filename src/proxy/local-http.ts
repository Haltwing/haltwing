import http from "node:http";
import type { JsonRpcRequest, JsonRpcResponse } from "../types.js";

const LOCAL_ORIGIN = /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i;
const LOCAL_HOST = /^(localhost|127\.0\.0\.1)(:\d+)?$/i;

/** True unless a browser says the request comes from a page that isn't served from this machine. */
export function isAllowedOrigin(req: http.IncomingMessage): boolean {
  const { origin } = req.headers;
  return origin === undefined || LOCAL_ORIGIN.test(origin);
}

/** False for DNS rebinding, where a website's own hostname is pointed at 127.0.0.1. */
export function isLocalHost(req: http.IncomingMessage): boolean {
  return LOCAL_HOST.test(req.headers.host ?? "");
}

export function sendJson(res: http.ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(body));
}

export function rejectForeignOrigin(req: http.IncomingMessage, res: http.ServerResponse): boolean {
  if (isAllowedOrigin(req)) return false;
  req.resume();
  sendJson(res, 403, { error: "Haltwing refuses requests from other websites" });
  return true;
}

function listenOnce(server: http.Server, port: number): Promise<void> {
  return new Promise((resolve, reject) => {
    const onError = (err: Error) => {
      server.off("listening", onListening);
      reject(err);
    };
    const onListening = () => {
      server.off("error", onError);
      resolve();
    };
    server.once("error", onError);
    server.once("listening", onListening);
    server.listen(port, "127.0.0.1");
  });
}

/**
 * Listens on `port`, or the next free one if another proxy already has it. The port right
 * after is skipped because it is the default for `haltwing mcp-http`.
 */
export async function listenOnFreePort(server: http.Server, port: number): Promise<number> {
  const candidates = port === 0 ? [0] : [port, ...Array.from({ length: 30 }, (_, i) => port + 2 + i)];
  for (const candidate of candidates) {
    try {
      await listenOnce(server, candidate);
      const addr = server.address();
      return typeof addr === "object" && addr ? addr.port : candidate;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "EADDRINUSE") throw err;
    }
  }
  throw new Error(`No free port for the Airlock between ${port} and ${port + 31}`);
}

/**
 * Waits for `port` to come free and then answers there too, so the console keeps working at its
 * usual address when the proxy that had it exits. Returns a function that stops all of this.
 */
export function takeOverPort(handler: http.RequestListener, port: number): () => Promise<void> {
  let taken: http.Server | undefined;
  let busy = false;
  const timer = setInterval(async () => {
    if (busy) return;
    busy = true;
    const candidate = http.createServer(handler);
    try {
      await listenOnce(candidate, port);
      candidate.unref();
      taken = candidate;
      clearInterval(timer);
    } catch {
      busy = false;
    }
  }, 2000);
  timer.unref();
  return async () => {
    clearInterval(timer);
    if (taken) await closeServer(taken);
  };
}

/** Closes without waiting for idle keep-alive connections, such as an open console tab. */
export function closeServer(server: http.Server): Promise<void> {
  return new Promise((resolve, reject) => {
    server.close((err) => (err ? reject(err) : resolve()));
    server.closeAllConnections();
  });
}

/**
 * Parses one client message. Anything the shields can't read must not be forwarded, because
 * the server might still understand it. That includes batches, which MCP dropped in 2025-06-18.
 */
export function parseClientMessage(raw: string): { message: JsonRpcRequest } | { refusal: JsonRpcResponse } {
  const refuse = (code: number, message: string) => ({
    refusal: { jsonrpc: "2.0" as const, id: null, error: { code, message: `HALTWING BLOCKED: ${message}` } },
  });
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return refuse(-32700, "Message is not valid JSON");
  }
  if (Array.isArray(parsed)) return refuse(-32600, "Batched messages are not supported. Send them one at a time.");
  if (typeof parsed !== "object" || parsed === null) return refuse(-32600, "Message is not a JSON-RPC object");
  return { message: parsed as JsonRpcRequest };
}
