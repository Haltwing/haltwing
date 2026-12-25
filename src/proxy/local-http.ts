import http from "node:http";
import type { JsonRpcRequest, JsonRpcResponse } from "../types.js";
import { duplicateKey, lookalikeKey } from "../util/json.js";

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

const MAX_REQUEST_BYTES = 64 * 1024 * 1024;

/**
 * Reads a request to forward. Null if there is nobody left to answer, or it was too large and
 * has been refused.
 */
export async function readRequest(req: http.IncomingMessage, res: http.ServerResponse): Promise<Buffer | null> {
  const tooLarge = () => {
    res.setHeader("Connection", "close");
    sendJson(res, 413, { error: "HALTWING BLOCKED: The request is too large" });
    return null;
  };
  if (Number(req.headers["content-length"]) > MAX_REQUEST_BYTES) return tooLarge();
  const chunks: Buffer[] = [];
  let size = 0;
  try {
    for await (const chunk of req as AsyncIterable<Buffer>) {
      size += chunk.length;
      if (size > MAX_REQUEST_BYTES) return tooLarge();
      chunks.push(chunk);
    }
  } catch {
    return null; // The client hung up halfway.
  }
  return Buffer.concat(chunks);
}

/** Runs an async handler. An unexpected error refuses this one request and never stops the proxy. */
export function safely(handler: (req: http.IncomingMessage, res: http.ServerResponse) => Promise<void>): http.RequestListener {
  return (req, res) => {
    handler(req, res).catch((err: unknown) => {
      if (res.destroyed) return;
      const message = err instanceof Error ? err.message : String(err);
      process.stderr.write(`[haltwing] Request refused: ${message}\n`);
      if (res.headersSent) {
        res.destroy();
        return;
      }
      sendJson(res, 503, { error: { type: "haltwing_refused", message: `HALTWING BLOCKED: This request could not be checked safely (${message})` } });
    });
  };
}

/** Listens on exactly `port`, because the client is configured with it. */
export async function listenOnPort(server: http.Server, port: number): Promise<number> {
  try {
    await listenOnce(server, port);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "EADDRINUSE") throw err;
    throw new Error(`Port ${port} is already in use. Stop what is using it, or choose another one with --port`);
  }
  const addr = server.address();
  return typeof addr === "object" && addr ? addr.port : port;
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
  const message = parsed as JsonRpcRequest;
  if (message.method !== undefined && typeof message.method !== "string") return refuse(-32600, "The method must be text");
  // From here on the original text is forwarded, so it must mean the same to every parser.
  const { params } = message;
  const unclear =
    duplicateKey(raw) ??
    lookalikeKey(message, ["jsonrpc", "id", "method", "params"]) ??
    (typeof params === "object" && params !== null ? lookalikeKey(params, ["name", "arguments"]) : undefined);
  if (unclear !== undefined) return refuse(-32600, `Message has an ambiguous key: ${JSON.stringify(unclear)}`);
  return { message };
}
