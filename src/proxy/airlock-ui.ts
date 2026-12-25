import crypto from "node:crypto";
import http from "node:http";
import type { AuditLogger } from "../audit/logger.js";
import type { ApprovalAirlock } from "../shields/approval.js";
import type { CircuitBreakerShield } from "../shields/circuit-breaker.js";
import { scanMcpJsonPayload } from "../shields/scanner.js";
import { approvalMessage, type OperatorGate } from "../shields/operator.js";
import type { AuditEntry, PendingApproval } from "../types.js";
import { closeServer, isAllowedOrigin, isLocalHost, listenOnFreePort, sendJson, takeOverPort } from "./local-http.js";
import { PEER_HEADER, type PeerRegistry } from "./peers.js";

export interface AirlockServerHandle {
  server: http.Server;
  url: string;
  close: () => Promise<void>;
}

const DASHBOARD_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>HALTWING // AIRLOCK</title>
<style>
  :root {
    --bg: #08080a;
    --panel: #111115;
    --border: #24242c;
    --text: #f3f4f6;
    --muted: #8b8d98;
    --red: #ef4444;
    --amber: #f59e0b;
    --green: #10b981;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 13px;
    line-height: 1.5;
  }
  .wrap { max-width: 1040px; margin: 0 auto; padding: 24px; }
  header {
    display: flex; align-items: center; justify-content: space-between;
    border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 20px;
  }
  .brand { font-size: 18px; font-weight: 800; letter-spacing: 0.1em; display: flex; align-items: center; gap: 10px; }
  .pill { padding: 3px 10px; border-radius: 3px; font-size: 11px; font-weight: 700; letter-spacing: 0.08em; }
  .pill-armed { background: rgba(16,185,129,0.15); color: var(--green); border: 1px solid rgba(16,185,129,0.4); }
  .pill-killed { background: rgba(239,68,68,0.2); color: var(--red); border: 1px solid var(--red); }
  .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 20px; }
  .card { background: var(--panel); border: 1px solid var(--border); padding: 14px; border-radius: 4px; }
  .label { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; }
  .val { font-size: 20px; font-weight: 700; margin-top: 4px; }
  h2 { font-size: 12px; text-transform: uppercase; letter-spacing: 0.1em; color: var(--muted); margin: 22px 0 10px; }
  .btn {
    border: 1px solid var(--border); background: #191920; color: var(--text);
    padding: 8px 14px; font-family: inherit; font-size: 12px; font-weight: 700;
    cursor: pointer; border-radius: 3px; letter-spacing: 0.04em;
  }
  .btn:hover { filter: brightness(1.15); }
  .btn-kill { background: var(--red); border-color: var(--red); color: #fff; }
  .btn-approve { background: var(--green); border-color: var(--green); color: #04130d; }
  .btn-deny { background: #26262f; border-color: #3f3f4e; color: #fff; }
  .approval-card {
    background: #170d0f; border: 1px solid rgba(239,68,68,0.6); padding: 16px;
    border-radius: 4px; margin-bottom: 12px;
  }
  .approval-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; }
  .sev-critical { color: var(--red); font-weight: 800; }
  .sev-high { color: var(--amber); font-weight: 800; }
  pre {
    background: #09090c; border: 1px solid var(--border); padding: 10px;
    overflow-x: auto; font-size: 12px; margin: 10px 0; color: #d1d5db;
  }
  .actions, .lock { display: flex; gap: 8px; }
  .lock[hidden], .btn[hidden] { display: none; }
  .lock input {
    background: var(--panel); border: 1px solid var(--border); color: var(--text);
    border-radius: 3px; padding: 8px 10px; font: inherit; width: 150px;
  }
  .btn:disabled { opacity: 0.4; cursor: not-allowed; }
  #note { color: var(--amber); min-height: 1.5em; margin: 0 0 12px; }
  .empty { color: var(--muted); border: 1px dashed var(--border); padding: 18px; text-align: center; border-radius: 4px; }
  .log-row {
    display: grid; grid-template-columns: 95px 190px 70px 1fr; gap: 10px;
    padding: 8px 10px; border-bottom: 1px solid #18181f; font-size: 12px;
  }
  .dec-ALLOW { color: var(--green); font-weight: 700; }
  .dec-BLOCK { color: var(--red); font-weight: 700; }
  .dec-HOLD { color: var(--amber); font-weight: 700; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <span>■ HALTWING</span>
      <span id="status-pill" class="pill pill-armed">ARMED</span>
    </div>
    <div class="actions">
      <form id="lock" class="lock" onsubmit="unlock(event)" hidden>
        <input id="passcode" type="password" autocomplete="off" aria-label="Operator passcode" placeholder="Passcode" />
        <button class="btn">UNLOCK</button>
      </form>
      <button id="relock" class="btn" onclick="lock()" hidden>LOCK</button>
      <button id="kill-btn" class="btn btn-kill" onclick="toggleKill()">ENGAGE GLOBAL KILL SWITCH</button>
    </div>
  </header>

  <div class="grid">
    <div class="card"><div class="label">Hourly Spend</div><div id="spend-hr" class="val">$0.00</div></div>
    <div class="card"><div class="label">Daily Spend</div><div id="spend-day" class="val">$0.00</div></div>
    <div class="card"><div class="label">Allowed Calls</div><div id="cnt-allow" class="val">0</div></div>
    <div class="card"><div class="label">Blocked Calls</div><div id="cnt-block" class="val">0</div></div>
  </div>

  <h2>Airlock Pending Approvals</h2>
  <p id="note" role="status"></p>
  <div id="pending"></div>

  <h2>Hash-Chained Audit Trail</h2>
  <div class="card" style="padding:0;" id="audit"></div>
</div>
<script>
let currentKilled = false;
let operator = null;
let signKey = null;
let relockTimer;
let pendingById = new Map();

const bytes = (b64) => Uint8Array.from(atob(b64), c => c.charCodeAt(0));
const utf8 = (s) => new TextEncoder().encode(s);

// The passcode never leaves this page. Only signatures made with it are sent.
async function unlock(event) {
  event.preventDefault();
  const input = document.getElementById('passcode');
  try {
    if (operator.iterations < 600000) throw new Error('This proxy asked for a weak key. Not using it.');
    const base = await crypto.subtle.importKey('raw', utf8(input.value.normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
    const seed = new Uint8Array(await crypto.subtle.deriveBits(
      { name: 'PBKDF2', hash: 'SHA-256', salt: bytes(operator.salt), iterations: operator.iterations }, base, 256));
    const pkcs8 = new Uint8Array([...bytes('MC4CAQAwBQYDK2VwBCIEIA=='), ...seed]);
    const key = await crypto.subtle.importKey('pkcs8', pkcs8, 'Ed25519', false, ['sign']);
    const pub = await crypto.subtle.importKey('raw', bytes(operator.publicKey), 'Ed25519', false, ['verify']);
    const probe = utf8('haltwing-unlock');
    if (!await crypto.subtle.verify('Ed25519', pub, await crypto.subtle.sign('Ed25519', key, probe), probe)) {
      throw new Error('Wrong passcode.');
    }
    signKey = key;
    keepUnlocked();
  } catch (err) {
    alert(err.name === 'NotSupportedError' ? 'This browser is too old to sign approvals. Update it.' : err.message);
  }
  input.value = '';
  refresh();
}

function lock() {
  signKey = null;
  clearTimeout(relockTimer);
  refresh();
}

function keepUnlocked() {
  clearTimeout(relockTimer);
  relockTimer = setTimeout(lock, 10 * 60 * 1000);
}

async function sign(message) {
  keepUnlocked();
  const signature = await crypto.subtle.sign('Ed25519', signKey, utf8(message));
  return btoa(String.fromCharCode(...new Uint8Array(signature)));
}

async function decide(id, decision) {
  const body = { decision };
  if (decision === 'approved') {
    const a = pendingById.get(id);
    if (!a || !signKey) return;
    body.signature = await sign('haltwing-approve-v1\\n' + JSON.stringify([a.id, a.agentId, a.serverId, a.toolName, a.redactedArgs]));
  }
  const res = await fetch('/api/approvals/' + encodeURIComponent(id) + '/decide', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });
  if (!res.ok) alert((await res.json().catch(() => ({}))).error || 'The proxy refused that.');
  refresh();
}

async function toggleKill() {
  const endpoint = currentKilled ? '/api/killswitch/reset' : '/api/killswitch/engage';
  const body = { reason: 'Manual dashboard kill switch engaged' };
  if (currentKilled) {
    if (!signKey) return;
    body.clearedAt = new Date().toISOString();
    body.signature = await sign('haltwing-reset-v1\\n' + body.clearedAt);
  }
  const res = await fetch(endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });
  if (!res.ok) alert((await res.json().catch(() => ({}))).error || 'The proxy refused that.');
  refresh();
}

function esc(s) {
  return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

async function refresh() {
  try {
    const res = await fetch('/api/state');
    const data = await res.json();
    const st = data.stats;
    currentKilled = st.killed;
    operator = data.operator;
    pendingById = new Map(data.pending.map(a => [a.id, a]));
    document.getElementById('lock').hidden = !operator || Boolean(signKey);
    document.getElementById('relock').hidden = !signKey;
    document.getElementById('note').textContent = !operator
      ? 'No operator passcode yet, so calls can only be denied. Run: haltwing passcode'
      : signKey ? '' : 'Locked. Enter your passcode to approve calls or reset the kill switch.';

    const pill = document.getElementById('status-pill');
    const killBtn = document.getElementById('kill-btn');
    if (st.killed) {
      pill.textContent = 'KILLED';
      pill.className = 'pill pill-killed';
      killBtn.textContent = 'RESET KILL SWITCH';
      killBtn.className = 'btn';
      killBtn.disabled = !signKey;
    } else {
      pill.textContent = 'ARMED';
      pill.className = 'pill pill-armed';
      killBtn.textContent = 'ENGAGE GLOBAL KILL SWITCH';
      killBtn.className = 'btn btn-kill';
      killBtn.disabled = false;
    }

    document.getElementById('spend-hr').textContent = '$' + st.spendHourUsd.toFixed(4) + ' / $' + st.maxSpendHourUsd.toFixed(2);
    document.getElementById('spend-day').textContent = '$' + st.spendDayUsd.toFixed(4) + ' / $' + st.maxSpendDayUsd.toFixed(2);
    document.getElementById('cnt-allow').textContent = st.totalAllowed;
    document.getElementById('cnt-block').textContent = st.totalBlocked;

    const pendingEl = document.getElementById('pending');
    if (!data.pending.length) {
      pendingEl.innerHTML = '<div class="empty">No paused actions. Airlock standing by.</div>';
    } else {
      pendingEl.innerHTML = data.pending.map(a => \`
        <div class="approval-card">
          <div class="approval-head">
            <div><span class="sev-\${esc(a.severity)}">[\${esc(a.severity.toUpperCase())}]</span> Agent <b>\${esc(a.agentId)}</b> → tool <b>\${esc(a.toolName)}</b></div>
            <div style="color:var(--muted)">\${esc(a.id)}</div>
          </div>
          <div style="color:var(--muted)">\${esc(a.ruleDescription)}</div>
          <pre>\${esc(a.redactedArgs)}</pre>
          <div class="actions">
            <button class="btn btn-approve" \${signKey && !st.killed ? '' : 'disabled'} onclick="decide('\${esc(a.id)}','approved')">APPROVE ONCE</button>
            <button class="btn btn-deny" onclick="decide('\${esc(a.id)}','denied')">DENY</button>
            <button class="btn btn-kill" onclick="decide('\${esc(a.id)}','killed')">KILL AGENT</button>
          </div>
        </div>
      \`).join('');
    }

    const auditEl = document.getElementById('audit');
    if (!data.audit.length) {
      auditEl.innerHTML = '<div class="empty" style="border:none;">No audit events recorded yet.</div>';
    } else {
      auditEl.innerHTML = data.audit.map(e => \`
        <div class="log-row">
          <div style="color:var(--muted)">\${esc(e.timestamp.slice(11,19))}</div>
          <div>\${esc(e.event)}</div>
          <div class="dec-\${esc(e.decision)}">\${esc(e.decision)}</div>
          <div style="color:var(--muted); overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">\${esc(JSON.stringify(e.details))}</div>
        </div>
      \`).join('');
    }
  } catch {}
}

refresh();
setInterval(refresh, 500);
</script>
</body>
</html>`;

const MAX_BODY_BYTES = 2 * 1024 * 1024;

class HttpError extends Error {
  constructor(
    public readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

async function readRawBody(req: http.IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += buf.length;
    if (size > MAX_BODY_BYTES) throw new HttpError(413, "Request body is too large");
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString("utf8");
}

async function readJsonBody(req: http.IncomingMessage): Promise<Record<string, unknown>> {
  // Browsers can't send this type cross-site without asking first, so it also blocks form posts.
  if (!/^application\/json\b/i.test(req.headers["content-type"] ?? "")) {
    throw new HttpError(415, "Send the body as Content-Type: application/json");
  }
  const raw = (await readRawBody(req)).trim();
  if (!raw) return {};
  let body: unknown;
  try {
    body = JSON.parse(raw);
  } catch {
    throw new HttpError(400, "Body is not valid JSON");
  }
  if (typeof body !== "object" || body === null || Array.isArray(body)) {
    throw new HttpError(400, "Body must be a JSON object");
  }
  return body as Record<string, unknown>;
}

function decodeId(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    throw new HttpError(400, "Malformed approval id");
  }
}

const KILLED_MESSAGE = "The kill switch is on. Reset it before approving this call.";
const NO_PASSCODE = "Set an operator passcode first. Run: haltwing passcode";
const BAD_SIGNATURE = "This needs the operator's signature. Unlock the console with your passcode.";

/** The console has to stay up when the log can't be read, because that is when someone needs it. */
function orElse<T>(fallback: T, read: () => T): T {
  try {
    return read();
  } catch {
    return fallback;
  }
}

/** Another proxy may run another version, and its entry in the shared folder may be anything. */
const areApprovals = (list: unknown): list is PendingApproval[] =>
  Array.isArray(list) && list.every((a: PendingApproval | null) => typeof a?.id === "string" && typeof a.createdAt === "string");

interface PeerState {
  stats: { totalAllowed: number; totalBlocked: number; recentErrorCount: number };
  pending: PendingApproval[];
  history: PendingApproval[];
}

export function verifySlackSignature(
  signingSecret: string,
  timestamp: string,
  rawBody: string,
  signature: string,
): boolean {
  const tsNum = Number(timestamp);
  if (!Number.isFinite(tsNum) || Math.abs(Math.floor(Date.now() / 1000) - tsNum) > 300) {
    return false;
  }
  const baseString = `v0:${timestamp}:${rawBody}`;
  const expected =
    "v0=" + crypto.createHmac("sha256", signingSecret).update(baseString).digest("hex");
  const expectedBuf = Buffer.from(expected, "utf8");
  const actualBuf = Buffer.from(signature, "utf8");
  if (expectedBuf.length !== actualBuf.length) return false;
  return crypto.timingSafeEqual(expectedBuf, actualBuf);
}

export async function startAirlockServer(options: {
  port: number;
  airlock: ApprovalAirlock;
  circuit: CircuitBreakerShield;
  audit: AuditLogger;
  /** Approvals and kill switch resets are refused unless this accepts their signature. */
  operator: OperatorGate;
  /** Other proxies sharing this config. Their held calls are shown and settled here too. */
  peers?: PeerRegistry;
  serverId?: string;
  slackSigningSecret?: string;
}): Promise<AirlockServerHandle> {
  const { port, airlock, circuit, audit, operator, peers, slackSigningSecret } = options;

  const requireOperator = (accepted: () => boolean) => {
    if (!operator.record()) throw new HttpError(403, NO_PASSCODE);
    if (!accepted()) throw new HttpError(401, BAD_SIGNATURE);
  };

  // Spend is recorded by llm-proxy. Reading it from the shared audit log lets every
  // Airlock show it, whichever proxy the console is connected to.
  const currentStats = () => {
    const stats = circuit.getStats();
    const now = Date.now();
    return {
      ...stats,
      killReason: stats.killReason ?? null,
      spendHourUsd: Math.max(stats.spendHourUsd, orElse(0, () => audit.spendSince(now - 60 * 60 * 1000))),
      spendDayUsd: Math.max(stats.spendDayUsd, orElse(0, () => audit.spendSince(now - 24 * 60 * 60 * 1000))),
    };
  };

  const handle = async (req: http.IncomingMessage, res: http.ServerResponse): Promise<void> => {
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    const fromPeer = req.headers[PEER_HEADER] !== undefined;
    // Slack reaches this one through a tunnel with its own hostname. It is checked by signature.
    const isSlackWebhook = req.method === "POST" && url.pathname === "/api/webhooks/slack";
    if (!isAllowedOrigin(req) || (!isSlackWebhook && !isLocalHost(req))) {
      throw new HttpError(403, "The Airlock only answers this machine");
    }
    const origin = req.headers.origin;
    if (origin) {
      res.setHeader("Vary", "Origin");
      res.setHeader("Access-Control-Allow-Origin", origin);
      res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
      res.setHeader("Access-Control-Allow-Headers", "Content-Type");
    }
    if (req.method === "OPTIONS") {
      res.writeHead(204);
      res.end();
      return;
    }

    if (req.method === "GET" && url.pathname === "/") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "X-Frame-Options": "DENY" });
      res.end(DASHBOARD_HTML);
      return;
    }

    if (req.method === "GET" && url.pathname === "/api/state") {
      const stats = currentStats();
      let pending = airlock.listPending();
      let history = airlock.listHistory(20);
      if (!fromPeer && peers) {
        for (const { status, body } of await peers.ask("/api/state")) {
          const peer = body as PeerState | null;
          if (status !== 200 || !areApprovals(peer?.pending) || !areApprovals(peer.history)) continue;
          pending = pending.concat(peer.pending);
          history = history.concat(peer.history);
          stats.totalAllowed += Number(peer.stats?.totalAllowed) || 0;
          stats.totalBlocked += Number(peer.stats?.totalBlocked) || 0;
          stats.recentErrorCount += Number(peer.stats?.recentErrorCount) || 0;
        }
        pending.sort((a, b) => a.createdAt.localeCompare(b.createdAt));
        history = history.sort((a, b) => (b.decidedAt ?? "").localeCompare(a.decidedAt ?? "")).slice(0, 20);
      }
      const recent: AuditEntry[] = orElse([], () => audit.getRecent(40));
      sendJson(res, 200, { stats, pending, history, audit: recent, operator: operator.record() });
      return;
    }

    const decideMatch = url.pathname.match(/^\/api\/approvals\/([^/]+)\/decide$/);
    if (req.method === "POST" && decideMatch) {
      const id = decodeId(decideMatch[1]);
      const body = await readJsonBody(req);
      const decision = body.decision;
      if (decision !== "approved" && decision !== "denied" && decision !== "killed") {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "decision must be approved | denied | killed" }));
        return;
      }
      const held = airlock.listPending().find((a) => a.id === id);
      if (!held && !fromPeer && peers) {
        const replies = await peers.ask(url.pathname, { method: "POST", body: JSON.stringify(body) });
        const owner = replies.find((r) => r.status !== 404);
        if (owner) {
          sendJson(res, owner.status, owner.body);
          return;
        }
      }
      if (held && decision === "approved") {
        if (circuit.isKillSwitchEngaged()) throw new HttpError(409, KILLED_MESSAGE);
        requireOperator(() => operator.verify(approvalMessage(held), body.signature));
      }
      const decidedBy = typeof body.decidedBy === "string" ? body.decidedBy : "operator:dashboard";
      const updated = airlock.decide(id, decision, decidedBy);
      if (!updated) {
        res.writeHead(404, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Approval not found or already resolved" }));
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(updated));
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/killswitch/engage") {
      const body = await readJsonBody(req);
      const reason = typeof body.reason === "string" ? body.reason : "Engaged via API";
      circuit.engageKillSwitch(reason);
      audit.tryLog("KILLSWITCH_ENGAGED", "BLOCK", { reason });
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, stats: currentStats() }));
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/killswitch/reset") {
      const { clearedAt, signature } = (await readJsonBody(req)) as { clearedAt?: string; signature?: string };
      // Dated ahead, it would also clear kills that haven't happened yet.
      const dated = typeof clearedAt === "string" && Date.parse(clearedAt) < Date.now() + 5000;
      requireOperator(() => dated && circuit.resetKillSwitch({ clearedAt, signature }));
      audit.tryLog("KILLSWITCH_RESET", "ALLOW", { clearedAt });
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, stats: currentStats() }));
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/scan") {
      const body = await readJsonBody(req);
      sendJson(res, 200, scanMcpJsonPayload(body.config ?? body, "api:scan"));
      return;
    }

    if (isSlackWebhook) {
      if (!slackSigningSecret) {
        throw new HttpError(403, "Set slackSigningSecret (HALTWING_SLACK_SIGNING_SECRET) to approve from Slack");
      }
      const rawBody = await readRawBody(req);
      const ts = String(req.headers["x-slack-request-timestamp"] ?? "");
      const sig = String(req.headers["x-slack-signature"] ?? "");
      if (!verifySlackSignature(slackSigningSecret, ts, rawBody, sig)) {
        throw new HttpError(401, "Invalid Slack signature");
      }
      try {
        const form = new URLSearchParams(rawBody);
        const payloadRaw = form.get("payload") ?? rawBody;
        const payload = JSON.parse(payloadRaw) as {
          user?: { username?: string; name?: string };
          actions?: Array<{ value?: string }>;
        };
        const value = payload.actions?.[0]?.value ?? "";
        const [action, approvalId] = value.split(":");
        if (
          approvalId &&
          (action === "approved" || action === "denied" || action === "killed")
        ) {
          const actor = `slack:@${payload.user?.username ?? payload.user?.name ?? "operator"}`;
          // The one that holds the call may be another proxy. It checks the signature for itself.
          if (!airlock.knows(approvalId)) {
            if (fromPeer) throw new HttpError(404, "Approval not found or already resolved");
            const headers = Object.fromEntries(
              ["content-type", "x-slack-request-timestamp", "x-slack-signature"].map((h) => [h, String(req.headers[h] ?? "")]),
            );
            const replies = (await peers?.ask(url.pathname, { method: "POST", body: rawBody, headers })) ?? [];
            const owner = replies.find((r) => r.status === 200);
            if (owner) {
              sendJson(res, 200, owner.body);
              return;
            }
          }
          if (airlock.decideFromChat(approvalId, action, actor) === "applied") {
            sendJson(res, 200, {
              replace_original: true,
              text: `HALTWING AIRLOCK: *${action.toUpperCase()}* by ${actor} (\`${approvalId}\`)`,
            });
          } else {
            // Keep the card and its buttons: after a reset the call may still be waiting.
            sendJson(res, 200, {
              replace_original: false,
              response_type: "ephemeral",
              text: circuit.isKillSwitchEngaged() ? KILLED_MESSAGE : "That call was already resolved.",
            });
          }
          return;
        }
      } catch (err) {
        if (err instanceof HttpError) throw err;
        // Fall through to 400
      }
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Malformed Slack interactive payload" }));
      return;
    }

    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "Not found" }));
  };

  const onRequest: http.RequestListener = (req, res) => {
    handle(req, res).catch((err: unknown) => {
      if (res.headersSent) {
        res.destroy();
        return;
      }
      const known = err instanceof HttpError;
      if (!known) process.stderr.write(`[haltwing] Airlock request failed: ${String(err)}\n`);
      // The body may be only partly read, so don't reuse the connection.
      res.setHeader("Connection", "close");
      sendJson(res, known ? err.status : 500, { error: known ? err.message : "Internal error" });
    });
  };
  const server = http.createServer(onRequest);

  const airlockUrl = `http://127.0.0.1:${await listenOnFreePort(server, port)}`;
  airlock.setBaseUrl(airlockUrl);
  peers?.join(airlockUrl, options.serverId ?? "");
  const stopTakeOver = port !== 0 && !airlockUrl.endsWith(`:${port}`) ? takeOverPort(onRequest, port) : async () => {};
  return {
    server,
    url: airlockUrl,
    close: async () => {
      peers?.leave();
      await stopTakeOver();
      await closeServer(server);
    },
  };
}
