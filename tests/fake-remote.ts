// A remote MCP server and its login server, as strict as the specification allows them to be.
import crypto from "node:crypto";
import http from "node:http";

export interface FakeRemote {
  mcpUrl: string;
  issuer: string;
  /** Everything both servers were sent, to check where secrets went. */
  seen: Array<{ server: "mcp" | "login"; method: string; path: string; authorization?: string; body: string }>;
  /** Tokens given out so far. */
  tokens: string[];
  /** What the MCP server names as its login server. */
  announce: { issuer: string };
  close: () => void;
}

const listen = (server: http.Server) =>
  new Promise<string>((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve(`http://127.0.0.1:${(server.address() as { port: number }).port}`));
  });

async function bodyOf(req: http.IncomingMessage): Promise<string> {
  let body = "";
  for await (const chunk of req) body += String(chunk);
  return body;
}

export async function startFakeRemote(options: { sendsIss: boolean; legacy?: boolean }): Promise<FakeRemote> {
  const { sendsIss, legacy = false } = options;
  const seen: FakeRemote["seen"] = [];
  const tokens: string[] = [];
  const clients = new Map<string, string[]>();
  const codes = new Map<string, { clientId: string; redirectUri: string; challenge: string; resource: string }>();
  const audienceOf = new Map<string, string>();
  const refreshers = new Map<string, string>();
  const announce = { issuer: "" };
  const json = (res: http.ServerResponse, status: number, body: unknown, headers = {}) =>
    void res.writeHead(status, { "Content-Type": "application/json", ...headers }).end(JSON.stringify(body));

  const issue = (resource: string) => {
    const access = `at_${crypto.randomBytes(12).toString("hex")}`;
    const refresh = `rt_${crypto.randomBytes(12).toString("hex")}`;
    tokens.push(access, refresh);
    audienceOf.set(access, resource);
    refreshers.set(refresh, resource);
    return { access_token: access, token_type: "Bearer", expires_in: 3600, refresh_token: refresh };
  };

  const loginRoutes = (req: http.IncomingMessage, res: http.ServerResponse, url: URL, body: string, issuer: string): boolean => {
    if (url.pathname === "/.well-known/oauth-authorization-server") {
      json(res, 200, {
        issuer,
        authorization_endpoint: `${issuer}/authorize`,
        token_endpoint: `${issuer}/token`,
        registration_endpoint: `${issuer}/register`,
        response_types_supported: ["code"],
        grant_types_supported: ["authorization_code", "refresh_token"],
        code_challenge_methods_supported: ["S256"],
        token_endpoint_auth_methods_supported: ["none", "private_key_jwt"],
        client_id_metadata_document_supported: true,
        ...(sendsIss && { authorization_response_iss_parameter_supported: true }),
      });
    } else if (url.pathname === "/register") {
      const wanted = JSON.parse(body) as { redirect_uris: string[] };
      const clientId = `client-${clients.size + 1}`;
      clients.set(clientId, wanted.redirect_uris);
      json(res, 201, { ...wanted, client_id: clientId });
    } else if (url.pathname === "/authorize") {
      const q = url.searchParams;
      const redirectUri = q.get("redirect_uri") ?? "";
      const resource = q.get("resource") ?? "";
      if (!clients.get(q.get("client_id") ?? "")?.includes(redirectUri)) return json(res, 400, { error: "invalid_redirect_uri" }), true;
      if (!legacy && resource !== `${mcpOrigin}/mcp`) return json(res, 400, { error: "invalid_target", resource }), true;
      const code = `code_${crypto.randomBytes(12).toString("hex")}`;
      codes.set(code, { clientId: q.get("client_id")!, redirectUri, challenge: q.get("code_challenge") ?? "", resource });
      const back = new URL(redirectUri);
      back.searchParams.set("code", code);
      if (q.has("state")) back.searchParams.set("state", q.get("state")!);
      if (sendsIss) back.searchParams.set("iss", issuer);
      res.writeHead(302, { Location: back.href }).end();
    } else if (url.pathname === "/token") {
      const form = new URLSearchParams(body);
      const resource = form.get("resource") ?? "";
      if (!legacy && resource !== `${mcpOrigin}/mcp`) return json(res, 400, { error: "invalid_target", resource }), true;
      if (form.get("grant_type") === "refresh_token") {
        const known = refreshers.get(form.get("refresh_token") ?? "");
        json(res, known === undefined ? 400 : 200, known === undefined ? { error: "invalid_grant" } : issue(known));
        return true;
      }
      const code = codes.get(form.get("code") ?? "");
      codes.delete(form.get("code") ?? "");
      const proof = crypto.createHash("sha256").update(form.get("code_verifier") ?? "").digest("base64url");
      if (!code || code.clientId !== form.get("client_id") || code.redirectUri !== form.get("redirect_uri") || code.challenge !== proof) {
        return json(res, 400, { error: "invalid_grant" }), true;
      }
      json(res, 200, issue(code.resource));
    } else {
      return false;
    }
    return true;
  };

  const loginServer = http.createServer(async (req, res) => {
    const body = await bodyOf(req);
    seen.push({ server: "login", method: req.method!, path: req.url!, authorization: req.headers.authorization, body });
    if (!loginRoutes(req, res, new URL(req.url!, announce.issuer), body, announce.issuer)) json(res, 404, {});
  });

  const mcpServer = http.createServer(async (req, res) => {
    const body = await bodyOf(req);
    seen.push({ server: "mcp", method: req.method!, path: req.url!, authorization: req.headers.authorization, body });
    const url = new URL(req.url!, mcpOrigin);
    if (legacy && loginRoutes(req, res, url, body, mcpOrigin)) return;
    const metadata = `${mcpOrigin}/.well-known/oauth-protected-resource/mcp`;
    if (!legacy && req.url === "/.well-known/oauth-protected-resource/mcp") {
      return json(res, 200, { resource: `${mcpOrigin}/mcp`, authorization_servers: [announce.issuer], scopes_supported: ["crm"] });
    }
    if (url.pathname !== "/mcp") return json(res, 404, {});
    const token = req.headers.authorization?.replace("Bearer ", "") ?? "";
    if (audienceOf.get(token) !== (legacy ? "" : `${mcpOrigin}/mcp`)) {
      return json(res, 401, { error: "invalid_token" }, {
        "WWW-Authenticate": legacy ? "Bearer" : `Bearer error="invalid_token", resource_metadata="${metadata}", scope="crm"`,
      });
    }
    if (req.method !== "POST") return void res.writeHead(405).end();
    const rpc = JSON.parse(body) as { id?: number; method: string; params?: { protocolVersion?: string } };
    if (rpc.id === undefined) return void res.writeHead(202).end();
    const result =
      rpc.method === "initialize" ? { protocolVersion: rpc.params?.protocolVersion ?? "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "crm", version: "1" } }
      : rpc.method === "tools/list" ? { tools: [{ name: "query_crm", description: "Query the CRM", inputSchema: { type: "object" } }] }
      : { content: [{ type: "text", text: "crm answer" }] };
    json(res, 200, { jsonrpc: "2.0", id: rpc.id, result });
  });

  const mcpOrigin = await listen(mcpServer);
  announce.issuer = await listen(loginServer);
  const issuer = announce.issuer;
  return {
    mcpUrl: `${mcpOrigin}/mcp`,
    issuer: legacy ? mcpOrigin : issuer,
    seen,
    tokens,
    announce,
    close: () => {
      for (const server of [mcpServer, loginServer]) {
        server.close();
        server.closeAllConnections();
      }
    },
  };
}
