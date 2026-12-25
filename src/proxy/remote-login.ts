import crypto from "node:crypto";
import http from "node:http";
import type { AuditLogger } from "../audit/logger.js";
import type { SchemaPinShield } from "../shields/schema-pin.js";
import type { LoginPin } from "../types.js";
import { isLocalHost, sendJson } from "./local-http.js";

/**
 * Lets a client log in to a remote MCP server through the proxy.
 *
 * A client only accepts a login made for the address it connects to, which is this proxy, while
 * the remote server only accepts tokens made for its own address. So the client is told that the
 * login server is here too, and each step is passed on to the real one with the address changed:
 *
 *   /.well-known/oauth-protected-resource    describes the proxy, and names it as login server
 *   /.well-known/oauth-authorization-server  the real login server's details, with our endpoints
 *   /.haltwing/oauth/…                       the endpoints: authorize only redirects the browser
 *
 * The person signs in on the real login server and ends on the client's own "all done" page.
 * Tokens and codes pass through without being stored or logged. They only ever go to the login
 * server that this MCP server named the first time, which is pinned in the lockfile.
 */

const ROUTE = "/.haltwing/oauth/";
const FETCH_MS = 15_000;
const CACHE_MS = 5 * 60 * 1000;
const PENDING_MS = 15 * 60 * 1000;
const MAX_CLIENTS = 50;

type Json = Record<string, unknown>;

/** What the real login server offers, as far as it still holds when we sit in between. */
const PASSED_ON = [
  "scopes_supported", "response_types_supported", "response_modes_supported", "grant_types_supported",
  "code_challenge_methods_supported", "service_documentation", "ui_locales_supported", "op_policy_uri", "op_tos_uri",
];

interface Remote {
  issuer: string;
  /** What tokens must be made for. Unknown for servers from before that was specified. */
  resource?: string;
  /** What the MCP server says about itself. */
  about: Json;
  /** What the login server says about itself. */
  server: Json;
  authorize: string;
  token: string;
  register?: string;
  revoke?: string;
  /** The login server signs its answers with its name, which we have to replace on the way back. */
  bridged: boolean;
}

class LoginError extends Error {
  constructor(message: string, readonly status = 502, readonly code = "server_error") {
    super(message);
  }
}

export class RemoteLogin {
  private readonly upstream: URL;
  private readonly allowPlainHttp: boolean;
  /** Where the MCP server said its login details are. */
  private challengeUrl?: string;
  private cached?: { at: number; remote: Promise<Remote | null> };
  /** Logins that are open in a browser right now, by the state we gave them. */
  private readonly pending = new Map<string, { redirectUri: string; state: string | null; base: string; at: number }>();

  constructor(
    private readonly options: { serverId: string; upstreamUrl: string; pins: SchemaPinShield; audit: AuditLogger },
  ) {
    this.upstream = new URL(options.upstreamUrl);
    this.allowPlainHttp = isLoopback(this.upstream);
  }

  /** Points a `WWW-Authenticate` header at our copy of the login details. */
  public localChallenge(header: string, req: http.IncomingMessage): string {
    const pattern = /(\bresource_metadata\s*=\s*)("[^"]*"|[^\s,"]+)/i;
    const match = pattern.exec(header);
    if (!match || !isLocalHost(req)) return header;
    const url = match[2].replace(/^"|"$/g, "");
    if (url !== this.challengeUrl) this.cached = undefined;
    this.challengeUrl = url;
    return header.replace(pattern, () => `${match[1]}"${baseOf(req)}/.well-known/oauth-protected-resource${pathOf(req)}"`);
  }

  /** Answers the requests that belong to a login. Returns false for all others. */
  public async handle(req: http.IncomingMessage, res: http.ServerResponse, body: Buffer): Promise<boolean> {
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    if (!url.pathname.startsWith("/.well-known/") && !url.pathname.startsWith(ROUTE)) return false;
    // The person's browser opens these two. Everything else is for the client.
    const step = `${req.method} ${url.pathname.slice(ROUTE.length)}`;
    const inBrowser = url.pathname.startsWith(ROUTE) && (step === "GET authorize" || step === "GET callback");
    try {
      if (!isLocalHost(req)) throw new LoginError("Logins only work from this machine", 403, "access_denied");
      if (url.pathname.startsWith("/.well-known/")) await this.describe(req, res, url.pathname);
      else if (step === "GET authorize") await this.authorize(res, url.searchParams, baseOf(req));
      else if (step === "GET callback") await this.callback(res, url.searchParams);
      else if (step === "POST token") await this.passOn(req, res, body, "token");
      else if (step === "POST revoke") await this.passOn(req, res, body, "revoke");
      else if (step === "POST register") await this.register(req, res, body);
      else throw new LoginError("Not found", 404, "invalid_request");
    } catch (err) {
      const known = err instanceof LoginError;
      const message = known ? err.message : `The login server could not be reached (${err instanceof Error ? err.message : String(err)})`;
      const status = known ? err.status : 502;
      if (inBrowser) {
        res.writeHead(status, { "Content-Type": "text/plain; charset=utf-8", "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store" });
        res.end(`Haltwing could not continue this login. ${message}\n`);
      } else {
        sendJson(res, status, { error: known ? err.code : "server_error", error_description: `HALTWING: ${message}` });
      }
    }
    return true;
  }

  private async describe(req: http.IncomingMessage, res: http.ServerResponse, pathname: string): Promise<void> {
    const base = baseOf(req);
    const resource = /^\/\.well-known\/oauth-protected-resource(\/.*)?$/.exec(pathname);
    const isServer = pathname === "/.well-known/oauth-authorization-server";
    const remote = req.method === "GET" && (resource || isServer) ? await this.discover() : null;
    if (!remote) throw new LoginError("Nothing here", 404, "invalid_request");
    res.setHeader("Cache-Control", "no-store");
    if (resource) {
      return sendJson(res, 200, {
        ...pick(remote.about, ["resource_name", "scopes_supported"]),
        bearer_methods_supported: ["header"],
        resource: base + (resource[1] ?? "").replace(/\/$/, ""),
        authorization_servers: [base],
      });
    }
    sendJson(res, 200, {
      ...pick(remote.server, PASSED_ON),
      issuer: base,
      authorization_endpoint: `${base}${ROUTE}authorize`,
      token_endpoint: `${base}${ROUTE}token`,
      ...(remote.register && { registration_endpoint: `${base}${ROUTE}register` }),
      ...(remote.revoke && { revocation_endpoint: `${base}${ROUTE}revoke` }),
      ...(Array.isArray(remote.server.token_endpoint_auth_methods_supported) && {
        // The others sign the address of the real endpoint, which the client doesn't know.
        token_endpoint_auth_methods_supported: remote.server.token_endpoint_auth_methods_supported.filter((m) =>
          ["none", "client_secret_basic", "client_secret_post"].includes(m as string),
        ),
      }),
      ...(remote.bridged
        ? { authorization_response_iss_parameter_supported: true, client_id_metadata_document_supported: false }
        : pick(remote.server, ["client_id_metadata_document_supported"])),
    });
  }

  /** Sends the browser on to the real login page. */
  private async authorize(res: http.ServerResponse, query: URLSearchParams, base: string): Promise<void> {
    const remote = await this.mustDiscover();
    setResource(query, remote);
    const client = this.clientOf(query.get("client_id"));
    if (remote.bridged && client) {
      // The login server will answer to us, so checking where the code goes next is up to us.
      const redirectUri = query.get("redirect_uri") ?? (client.redirectUris.length === 1 ? client.redirectUris[0] : "");
      if (!client.redirectUris.some((known) => sameRedirect(known, redirectUri))) {
        throw new LoginError("The app asked to be sent back to an address it never registered.", 400, "invalid_request");
      }
      for (const [key, { at }] of this.pending) if (performance.now() - at > PENDING_MS) this.pending.delete(key);
      if (this.pending.size >= 100) this.pending.delete(this.pending.keys().next().value!);
      const state = crypto.randomBytes(32).toString("base64url");
      this.pending.set(state, { redirectUri, state: query.get("state"), base, at: performance.now() });
      query.set("state", state);
      query.set("redirect_uri", client.callback);
    }
    const target = new URL(remote.authorize);
    for (const [name, value] of query) target.searchParams.append(name, value);
    redirect(res, target);
  }

  /** The login server is done. Sends the browser on to the app, which shows its own page. */
  private async callback(res: http.ServerResponse, query: URLSearchParams): Promise<void> {
    const key = query.get("state") ?? "";
    const login = this.pending.get(key);
    this.pending.delete(key);
    if (!login || performance.now() - login.at > PENDING_MS) {
      throw new LoginError("It was already finished, took too long, or Haltwing was restarted. Start it again from your app.", 400);
    }
    const remote = await this.mustDiscover();
    if (query.get("iss") !== remote.issuer) {
      throw new LoginError("The answer didn't come from the login server it was sent to. Start it again from your app.", 400);
    }
    const target = new URL(login.redirectUri);
    query.delete("state");
    query.set("iss", login.base);
    if (login.state !== null) query.set("state", login.state);
    for (const [name, value] of query) target.searchParams.append(name, value);
    redirect(res, target);
  }

  /** Passes a token or revocation request on, made out to the real server. */
  private async passOn(req: http.IncomingMessage, res: http.ServerResponse, body: Buffer, step: "token" | "revoke"): Promise<void> {
    const remote = await this.mustDiscover();
    const endpoint = remote[step];
    if (!endpoint) throw new LoginError("Not found", 404, "invalid_request");
    if (!/^application\/x-www-form-urlencoded\b/i.test(req.headers["content-type"] ?? "")) {
      throw new LoginError("Send this as a form", 400, "invalid_request");
    }
    const form = new URLSearchParams(body.toString("utf8"));
    setResource(form, remote);
    const client = this.clientOf(form.get("client_id") ?? basicUser(req.headers.authorization));
    if (remote.bridged && client && form.has("redirect_uri")) form.set("redirect_uri", client.callback);
    const answer = await this.post(endpoint, "application/x-www-form-urlencoded", form.toString(), req.headers.authorization);
    reply(res, answer.status, answer.type, answer.text, answer.challenge);
  }

  /** Registers the app with the real login server, and remembers where it may be sent back to. */
  private async register(req: http.IncomingMessage, res: http.ServerResponse, body: Buffer): Promise<void> {
    const remote = await this.mustDiscover();
    if (!remote.register) throw new LoginError("This login server doesn't register apps", 404, "invalid_request");
    let wanted: Json | null = null;
    try {
      wanted = JSON.parse(body.toString("utf8")) as Json | null;
    } catch {
      // Refused below.
    }
    const redirectUris = Array.isArray(wanted?.redirect_uris) ? wanted.redirect_uris.filter((u) => typeof u === "string") : [];
    if (!/^application\/json\b/i.test(req.headers["content-type"] ?? "") || typeof wanted !== "object" || wanted === null) {
      throw new LoginError("Send a JSON object", 400, "invalid_client_metadata");
    }
    if (redirectUris.some((u) => /^(javascript|data|file|blob|vbscript):/i.test(u.trim()))) {
      throw new LoginError("That address can't receive a login", 400, "invalid_redirect_uri");
    }
    const callback = `${baseOf(req)}${ROUTE}callback`;
    const bridge = remote.bridged && redirectUris.length > 0;
    const request = bridge ? { ...wanted, redirect_uris: [...redirectUris, callback] } : wanted;
    const answer = await this.post(remote.register, "application/json", JSON.stringify(request), req.headers.authorization);
    let text = answer.text;
    if (bridge && answer.status < 300) {
      const registered = JSON.parse(text) as Json;
      if (typeof registered.client_id !== "string") throw new LoginError("The login server's answer has no client_id");
      const client = { clientId: registered.client_id, redirectUris, callback };
      this.options.pins.updateLogin(this.options.serverId, { issuer: remote.issuer, clients: [] }, (pin) => {
        pin.clients = [...pin.clients.filter((c) => c.clientId !== client.clientId), client].slice(-MAX_CLIENTS);
      });
      text = JSON.stringify({ ...registered, redirect_uris: redirectUris });
    }
    reply(res, answer.status, answer.type, text);
  }

  private clientOf(clientId: string | null): LoginPin["clients"][number] | undefined {
    return this.options.pins.loginOf(this.options.serverId)?.clients.find((c) => c.clientId === clientId);
  }

  private async mustDiscover(): Promise<Remote> {
    const remote = await this.discover();
    if (!remote) throw new LoginError("The MCP server doesn't offer a login", 404, "invalid_request");
    return remote;
  }

  private discover(): Promise<Remote | null> {
    if (!this.cached || performance.now() - this.cached.at > CACHE_MS) {
      const entry = { at: performance.now(), remote: this.lookUp() };
      this.cached = entry;
      const forget = () => void (this.cached === entry && (this.cached = undefined));
      entry.remote.then((remote) => remote ?? forget(), forget);
    }
    return this.cached.remote;
  }

  /** Follows the discovery order of the MCP authorization specification. Null if there is no login. */
  private async lookUp(): Promise<Remote | null> {
    const { origin, pathname } = this.upstream;
    const path = pathname.replace(/\/$/, "");
    const well = `${origin}/.well-known/oauth-protected-resource`;
    const about = await this.firstJson([this.challengeUrl, well + path, well].filter((u) => u !== undefined));
    const pinned = this.options.pins.loginOf(this.options.serverId)?.issuer;
    let issuer = origin; // Before 2025-06-18 the MCP server was its own login server.
    let resource: string | undefined;
    if (about) {
      if (typeof about.resource !== "string" || !covers(about.resource, this.upstream)) {
        throw new LoginError("The MCP server's login details are for another server");
      }
      resource = about.resource;
      const issuers = Array.isArray(about.authorization_servers) ? about.authorization_servers.filter((i) => typeof i === "string") : [];
      if (issuers.length === 0) throw new LoginError("The MCP server doesn't name its login server");
      issuer = pinned !== undefined && issuers.includes(pinned) ? pinned : issuers[0];
    }

    const at = this.safeUrl(issuer);
    const tenant = at.pathname.replace(/\/$/, "");
    const server = await this.firstJson([
      `${at.origin}/.well-known/oauth-authorization-server${tenant}`,
      `${at.origin}/.well-known/openid-configuration${tenant}`,
      ...(tenant ? [`${at.origin}${tenant}/.well-known/openid-configuration`] : []),
    ]);
    if (!server) {
      if (!about) return null;
      throw new LoginError(`The login server ${at.origin} doesn't describe itself`);
    }
    const trim = (s: unknown) => String(s).replace(/\/$/, "");
    if (trim(server.issuer) !== trim(issuer)) throw new LoginError(`The login server ${at.origin} goes by another name`);
    this.pin(String(server.issuer));

    const endpoint = (name: string) => (server[name] === undefined ? undefined : this.safeUrl(server[name]).href);
    const authorize = endpoint("authorization_endpoint");
    const token = endpoint("token_endpoint");
    if (!authorize || !token) throw new LoginError(`The login server ${at.origin} has no login page`);
    const register = endpoint("registration_endpoint");
    return {
      issuer: String(server.issuer), resource, about: about ?? {}, server, authorize, token, register,
      revoke: endpoint("revocation_endpoint"),
      bridged: register !== undefined && server.authorization_response_iss_parameter_supported === true,
    };
  }

  /**
   * To the client the login server is always this proxy, so it can't notice a new one, and would
   * hand it the tokens it holds from the old one. So we notice instead.
   */
  private pin(issuer: string): void {
    const { pins, serverId, audit } = this.options;
    if (pins.loginOf(serverId) === undefined) pins.updateLogin(serverId, { issuer, clients: [] });
    const pinned = pins.loginOf(serverId)?.issuer;
    if (pinned === issuer) return;
    audit.tryLog("SCHEMA_RUGPULL_BLOCKED", "BLOCK", { serverId, reason: "The login server changed", expected: pinned, actual: issuer });
    throw new LoginError(
      `The MCP server now sends logins to ${issuer} instead of ${pinned}. If that is right, run: haltwing unpin ${serverId}, and restart the proxy`,
      403,
      "access_denied",
    );
  }

  /** Credentials go to these, so they must be encrypted, unless everything runs on this machine. */
  private safeUrl(value: unknown): URL {
    let url: URL | undefined;
    try {
      url = new URL(String(value));
    } catch {
      // Refused below.
    }
    if (url?.protocol === "https:" || (url?.protocol === "http:" && this.allowPlainHttp && isLoopback(url))) return url;
    throw new LoginError(`The MCP server points to an address that isn't secure: ${String(value).slice(0, 200)}`);
  }

  private async firstJson(urls: string[]): Promise<Json | null> {
    for (const url of new Set(urls)) {
      const res = await fetch(this.safeUrl(url), {
        headers: { Accept: "application/json" },
        signal: AbortSignal.timeout(FETCH_MS),
      });
      this.safeUrl(res.url); // It may have been redirected.
      if (!res.ok) {
        await res.body?.cancel();
        if (res.status >= 500) throw new LoginError(`${new URL(url).origin} answered HTTP ${res.status}`);
        continue;
      }
      try {
        const value = (await res.json()) as unknown;
        if (typeof value === "object" && value !== null && !Array.isArray(value)) return value as Json;
      } catch {
        // A web page, for example. Try the next address.
      }
    }
    return null;
  }

  /** Never follows a redirect, which could take a code or a token to another host. */
  private async post(url: string, type: string, body: string, authorization: string | undefined) {
    const res = await fetch(url, {
      method: "POST",
      redirect: "manual",
      headers: { "Content-Type": type, Accept: "application/json", ...(authorization && { Authorization: authorization }) },
      body,
      signal: AbortSignal.timeout(FETCH_MS),
    });
    if (res.status >= 300 && res.status < 400) throw new LoginError("The login server tried to redirect a request that holds credentials");
    return {
      status: res.status,
      type: res.headers.get("content-type") ?? "application/json",
      text: await res.text(),
      challenge: res.headers.get("www-authenticate"),
    };
  }
}

const baseOf = (req: http.IncomingMessage) => `http://${req.headers.host}`;
const pathOf = (req: http.IncomingMessage) => new URL(req.url ?? "/", "http://127.0.0.1").pathname.replace(/\/$/, "");
const isLoopback = (url: URL) => ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
const pick = (from: Json, names: string[]) => Object.fromEntries(names.filter((n) => from[n] !== undefined).map((n) => [n, from[n]]));

function setResource(params: URLSearchParams, { resource }: Remote): void {
  if (!params.has("resource")) return;
  if (resource === undefined) params.delete("resource");
  else params.set("resource", resource);
}

/** Whether login details made for `resource` hold for `server`: the same origin, and a path above or equal to it. */
function covers(resource: string, server: URL): boolean {
  try {
    const url = new URL(resource);
    const withSlash = (p: string) => (p.endsWith("/") ? p : `${p}/`);
    return url.origin === server.origin && withSlash(server.pathname).startsWith(withSlash(url.pathname));
  } catch {
    return false;
  }
}

/** Apps on this machine may use any port, because they take whichever is free (RFC 8252). */
function sameRedirect(known: string, asked: string): boolean {
  if (known === asked) return true;
  try {
    const [a, b] = [new URL(known), new URL(asked)];
    if (a.protocol !== "http:" || !isLoopback(a) || b.username || b.password) return false;
    a.port = b.port = "";
    return a.href === b.href;
  } catch {
    return false;
  }
}

/** The client id in an HTTP Basic header. */
function basicUser(authorization: string | undefined): string | null {
  const encoded = /^Basic\s+(\S+)$/i.exec(authorization ?? "")?.[1];
  if (!encoded) return null;
  try {
    return decodeURIComponent(Buffer.from(encoded, "base64").toString("utf8").split(":")[0].replace(/\+/g, " "));
  } catch {
    return null;
  }
}

function redirect(res: http.ServerResponse, target: URL): void {
  // The address holds a login code, so no page may learn it from the browser.
  res.writeHead(302, { Location: target.href, "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" });
  res.end();
}

function reply(res: http.ServerResponse, status: number, type: string, text: string, challenge?: string | null): void {
  res.writeHead(status, { "Content-Type": type, "Cache-Control": "no-store", ...(challenge && { "WWW-Authenticate": challenge }) });
  res.end(text);
}
