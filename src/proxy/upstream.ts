import http from "node:http";
import https from "node:https";
import { pipeline, type Readable } from "node:stream";
import zlib from "node:zlib";

const CONNECT_MS = 15_000;
const MAX_REDIRECTS = 3;

/** These describe one connection, not the message, so they aren't passed on. */
const HOP_BY_HOP = new Set([
  "connection", "keep-alive", "proxy-connection", "proxy-authenticate", "proxy-authorization",
  "te", "trailer", "transfer-encoding", "upgrade", "expect", "host", "content-length",
]);

export interface UpstreamResponse {
  status: number;
  headers: http.IncomingHttpHeaders;
  /** Already decompressed. */
  body: Readable;
}

/**
 * Sends a request on, with whatever credentials the client put in it. A redirect to another
 * origin is refused, because it would hand those credentials and the call itself to that host.
 */
export async function requestUpstream(options: {
  url: string;
  method: string;
  headers: http.IncomingHttpHeaders;
  body: Buffer;
  signal: AbortSignal;
}): Promise<UpstreamResponse> {
  const headers: Record<string, string> = {};
  for (const [name, value] of Object.entries(options.headers)) {
    // The origin was checked here already, and names this machine, which a remote server refuses.
    if (HOP_BY_HOP.has(name) || name === "origin" || typeof value !== "string") continue;
    headers[name] = value;
  }
  headers["accept-encoding"] = "identity"; // The shields have to read the answer.
  if (options.body.length > 0) headers["content-length"] = String(options.body.length);

  let url = new URL(options.url);
  for (let hops = 0; ; hops++) {
    const res = await send(url, { ...options, headers });
    const status = res.statusCode ?? 502;
    const keepsMethod = status === 307 || status === 308 || (status >= 301 && status <= 303 && options.method === "GET");
    if (!keepsMethod || !res.headers.location) return { status, headers: res.headers, body: decoded(res) };
    res.resume();
    const next = new URL(res.headers.location, url);
    if (next.origin !== url.origin) {
      throw new Error(`${url.origin} redirects to ${next.origin}, which Haltwing doesn't follow. If you trust that address, use it as --upstream`);
    }
    if (hops === MAX_REDIRECTS) throw new Error(`${url.origin} redirects too many times`);
    url = next;
  }
}

function send(
  url: URL,
  { method, headers, body, signal }: { method: string; headers: Record<string, string>; body: Buffer; signal: AbortSignal },
): Promise<http.IncomingMessage> {
  return new Promise((resolve, reject) => {
    const req = (url.protocol === "https:" ? https : http).request(url, { method, headers, signal }, resolve);
    // Only connecting has a limit. An answer may take as long as the tool behind it.
    const timer = setTimeout(() => req.destroy(new Error(`${url.origin} did not answer`)), CONNECT_MS);
    const connected = () => clearTimeout(timer);
    req.on("socket", (socket) => (socket.connecting ? socket.once("connect", connected) : connected()));
    req.on("close", connected);
    req.on("error", reject);
    req.end(body.length > 0 ? body : undefined);
  });
}

/** Some servers compress even when asked not to. */
function decoded(res: http.IncomingMessage): Readable {
  const encoding = (res.headers["content-encoding"] ?? "identity").toLowerCase();
  if (encoding === "identity") return res;
  const unzip =
    encoding === "gzip" || encoding === "x-gzip" ? zlib.createGunzip()
    : encoding === "deflate" ? zlib.createInflate()
    : encoding === "br" ? zlib.createBrotliDecompress()
    : null;
  if (!unzip) {
    res.destroy();
    throw new Error(`The server's answer is compressed in an unknown way (${encoding})`);
  }
  return pipeline(res, unzip, () => {});
}

export async function readAll(body: Readable): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of body as AsyncIterable<Buffer>) chunks.push(chunk);
  return Buffer.concat(chunks);
}

/** Aborts when the client hangs up before it was answered. */
export function hangUpSignal(res: http.ServerResponse): AbortSignal {
  const controller = new AbortController();
  res.on("close", () => {
    if (!res.writableFinished) controller.abort();
  });
  return controller.signal;
}

/** Writes at the pace the client reads. */
export async function write(res: http.ServerResponse, text: string | Buffer): Promise<void> {
  if (res.destroyed || res.write(text)) return;
  await new Promise<void>((resolve) => {
    const done = () => {
      res.off("drain", done);
      res.off("close", done);
      resolve();
    };
    res.once("drain", done);
    res.once("close", done);
  });
}
