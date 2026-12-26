import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import type { AuditLogger } from "../audit/logger.js";
import { forSlack, type ApprovalAirlock } from "../shields/approval.js";
import { usedUpCap, type CircuitBreakerShield } from "../shields/circuit-breaker.js";
import { killByPerson, killProblem } from "../shields/kill.js";
import { scanMcpJsonPayload } from "../shields/scanner.js";
import { approvalMessage, type OperatorGate } from "../shields/operator.js";
import { proxiesElsewhere, proxiesWithOtherPasscode, stillOtherPasscode, userKillFile } from "../shields/running.js";
import type { AuditEntry, PendingApproval } from "../types.js";
import { closeServer, isAllowedOrigin, isLocalHost, listenOnFreePort, sendJson, takeOverPort } from "./local-http.js";
import { DEADLINE_HEADER, NO_REPLY, PEER_HEADER, type PeerRegistry } from "./peers.js";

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
  .pill-lost { background: rgba(245,158,11,0.15); color: var(--amber); border: 1px solid rgba(245,158,11,0.4); }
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
  .approval-card.check { background: #15110a; border-color: rgba(245,158,11,0.55); }
  .approval-card.routine { background: #0b1310; border-color: rgba(16,185,129,0.5); }
  .approval-card.done { background: var(--panel); border-color: var(--border); color: var(--muted); }
  .approval-card.stopped { background: #170d0f; border-color: var(--red); }
  /* Both are in the same place, so the card keeps its height when one takes over from the other. */
  .top { display: grid; }
  .top > * { grid-area: 1 / 1; min-width: 0; }
  .end { display: none; align-self: center; overflow-wrap: anywhere; }
  .stopped .end { display: block; }
  .stopped .help { visibility: hidden; }
  .end b { display: block; color: var(--red); font-size: 56px; line-height: 1; font-weight: 800; letter-spacing: 0.04em; }
  .end p { color: var(--text); font-size: 17px; font-weight: 600; margin: 16px 0 0; }
  .help { padding-bottom: 14px; margin-bottom: 14px; border-bottom: 1px solid var(--border); overflow-wrap: anywhere; }
  .verdict { white-space: nowrap; font-size: 15px; font-weight: 800; letter-spacing: 0.08em; padding: 4px 10px; border-radius: 3px; background: var(--red); color: #fff; }
  .check .verdict { background: var(--amber); color: #1a1000; }
  .routine .verdict { background: var(--green); color: #04130d; }
  .does { font-size: 20px; line-height: 1.4; font-weight: 700; margin: 14px 0 0; }
  .name { background: rgba(255,255,255,0.1); border-radius: 3px; padding: 0 4px; }
  .more { color: var(--amber); font-weight: 700; margin: 6px 0 0; }
  .facts { display: grid; grid-template-columns: 170px 1fr; gap: 8px 16px; margin: 16px 0 0; }
  .facts dt { color: var(--muted); }
  .facts dd { margin: 0; }
  .approval-card.done pre { color: var(--muted); }
  .result { align-self: center; font-weight: 700; }
  .muted { color: var(--muted); }
  .killed {
    background: rgba(239,68,68,0.1); border: 1px solid var(--red); border-radius: 4px;
    padding: 14px 16px; margin-bottom: 20px; overflow-wrap: anywhere;
  }
  .killed .actions { margin-top: 10px; align-items: center; }
  .killed[hidden], .killed .actions[hidden], .empty[hidden] { display: none; }
  .approval-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; }
  .sev-critical { color: var(--red); font-weight: 800; }
  .sev-high { color: var(--amber); font-weight: 800; }
  pre {
    background: #09090c; border: 1px solid var(--border); padding: 10px;
    white-space: pre-wrap; overflow-wrap: anywhere; font-size: 12px; margin: 10px 0; color: #d1d5db;
  }
  pre.whole { max-height: 50vh; overflow-y: auto; color-scheme: dark; }
  .actions, .lock { display: flex; gap: 8px; }
  .approval-card .actions { flex-wrap: wrap; }
  .lock[hidden], .btn[hidden] { display: none; }
  .lock input {
    background: var(--panel); border: 1px solid var(--border); color: var(--text);
    border-radius: 3px; padding: 8px 10px; font: inherit; width: 150px;
  }
  .btn:disabled, .btn.moving { opacity: 0.4; cursor: not-allowed; }
  #note { color: var(--amber); min-height: 1.5em; margin: 0 0 12px; }
  .empty { color: var(--muted); border: 1px dashed var(--border); padding: 18px; text-align: center; border-radius: 4px; }
  .log-row {
    display: grid; grid-template-columns: 95px 190px 70px 1fr; gap: 10px;
    padding: 8px 10px; border-bottom: 1px solid #18181f; font-size: 12px;
  }
  .dec-ALLOW { color: var(--green); font-weight: 700; }
  .dec-BLOCK { color: var(--red); font-weight: 700; }
  .dec-HOLD { color: var(--amber); font-weight: 700; }
  @media (max-width: 640px) {
    .wrap { padding: 16px; }
    header, header .actions { flex-wrap: wrap; gap: 10px; }
    .grid { grid-template-columns: 1fr 1fr; }
    .val { font-size: 16px; }
    .help .approval-head { flex-wrap: wrap; gap: 6px; }
    .facts { grid-template-columns: 1fr; gap: 0; }
    .facts dd { margin-bottom: 10px; }
    .does { font-size: 17px; }
    .end b { font-size: 44px; }
    .log-row { grid-template-columns: 1fr auto; gap: 2px 10px; }
  }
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
      <form id="lock" class="lock" hidden>
        <input id="passcode" type="password" autocomplete="off" aria-label="Operator passcode" placeholder="Passcode" />
        <button class="btn">UNLOCK</button>
      </form>
      <button id="relock" class="btn" hidden>LOCK</button>
      <button id="kill-btn" class="btn btn-kill">ENGAGE GLOBAL KILL SWITCH</button>
    </div>
  </header>

  <div id="killed" class="killed" role="alert" hidden>
    <b>The kill switch is on, so every call is refused.</b>
    <div id="kill-reason"></div>
    <div id="reset-ask" class="actions">
      <button id="reset-btn" class="btn">RESET KILL SWITCH</button>
      <span id="reset-how" class="muted"></span>
    </div>
    <div id="reset-confirm" class="actions" hidden>
      <span>Let agents run again?</span>
      <button id="reset-no" class="btn">KEEP STOPPED</button>
      <button id="reset-yes" class="btn">YES, RESET</button>
    </div>
  </div>

  <div class="grid">
    <div class="card"><div class="label">Hourly Spend</div><div id="spend-hr" class="val">$0.00</div></div>
    <div class="card"><div class="label">Daily Spend</div><div id="spend-day" class="val">$0.00</div></div>
    <div class="card"><div class="label">Allowed Calls</div><div id="cnt-allow" class="val">0</div></div>
    <div class="card"><div class="label">Blocked Calls</div><div id="cnt-block" class="val">0</div></div>
  </div>

  <h2>Airlock Pending Approvals</h2>
  <p id="note" role="status"></p>
  <div id="pending"><div id="no-pending" class="empty">No paused actions. Airlock standing by.</div></div>

  <h2>Hash-Chained Audit Trail</h2>
  <div class="card" style="padding:0;" id="audit"></div>
</div>
<script>
// A click only counts on a button that has been in its place this long. Otherwise the second half of
// a double-click, or a click on a card that just slid up, would decide a call nobody looked at.
// The kill switch is different: stopping everything a second too early or twice does no harm.
const STILL_MS = 800;
const KEEP_DONE_MS = 3000;
// Long enough to read that it was stopped.
const KEEP_STOPPED_MS = 12000;
const KEEP_DONE_MAX_MS = 30000;

let operator = null;
let signKey = null;
let signKeyFor = '';
let passcodeChanged = false;
let silent = [];
let everyoneStopped = false;
let notStopped = '';
let relockTimer;
let stats = null;
let online = true;
let confirming = false;
let message = '';
let messageUntil = 0;
let asked = 0;
let ignoreUpTo = 0;
let pointerOnCards = false;
let countedAt = -Infinity;
const cards = new Map();
const movedAt = new Map();

const $ = (id) => document.getElementById(id);
const bytes = (b64) => Uint8Array.from(atob(b64), c => c.charCodeAt(0));
const utf8 = (s) => new TextEncoder().encode(s);

function places() {
  const at = new Map();
  for (const button of document.querySelectorAll('button')) {
    const { left, top, width } = button.getBoundingClientRect();
    if (width > 0) at.set(button, Math.round(left) + ',' + Math.round(top));
  }
  return at;
}

/** Every change to the page goes through here, so that no button moves without being noticed. */
function change(edit) {
  const before = places();
  edit();
  const now = performance.now();
  for (const [button, place] of places()) {
    if (before.get(button) === place) continue;
    movedAt.set(button, now);
    button.classList.add('moving');
    setTimeout(() => {
      if (performance.now() - movedAt.get(button) >= STILL_MS - 20) button.classList.remove('moving');
    }, STILL_MS);
  }
}

/**
 * The browser numbers clicks that follow each other fast, and only one of them may count. It has to be one
 * that was let through, or someone who starts a moment too early and keeps clicking is never heard.
 * A disabled button swallows clicks, so the first one here may have a number. It then belongs to the click
 * that counted before it only if that wasn't too long ago for so many clicks.
 */
document.addEventListener('click', (event) => {
  const now = performance.now();
  if (event.detail <= 1) countedAt = -Infinity;
  const button = event.target.closest('button');
  if (!button) return;
  const again = now - countedAt < event.detail * 1000;
  const tooSoon = now - (movedAt.get(button) ?? -Infinity) < STILL_MS;
  if (button !== $('kill-btn') && (again || tooSoon)) {
    event.preventDefault();
    event.stopPropagation();
  } else if (!again) {
    countedAt = now;
  }
}, true);

function tell(text, ms = 10000) {
  message = text;
  messageUntil = performance.now() + ms;
  change(renderNote);
}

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
    signKeyFor = operator.publicKey;
    keepUnlocked();
  } catch (err) {
    tell(err.name === 'NotSupportedError' ? 'This browser is too old to sign approvals. Update it.' : err.message);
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

/** Returns the answer, or null after saying what went wrong. */
async function post(path, body, failed) {
  let res;
  try {
    res = await fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  } catch {
    tell("Can't reach Haltwing. " + failed);
    return null;
  }
  const answer = await res.json().catch(() => ({}));
  // Whatever was asked for before this is out of date now.
  ignoreUpTo = asked;
  if (res.ok) return answer;
  // Not this passcode, so ask for it again.
  if (res.status === 401) lock();
  tell(answer.error || 'The proxy refused that. ' + failed);
  return null;
}

/** The card is passed in, not looked up by place, so a click can only decide the call it shows. */
async function decide(card, decision) {
  if (card.busy || card.result) return;
  const a = card.approval;
  const body = { decision };
  card.busy = true;
  change(() => renderCard(card));
  try {
    if (decision === 'approved') {
      if (!signKey) return;
      body.signature = await sign('haltwing-approve-v1\\n' + JSON.stringify([a.id, a.agentId, a.serverId, a.toolName, a.redactedArgs]));
    }
    const settled = await post('/api/approvals/' + encodeURIComponent(a.id) + '/decide', body, 'Nothing was decided.');
    if (settled) finish(card, settled);
  } finally {
    card.busy = false;
    change(() => renderCard(card));
  }
  refresh();
}

/** Only ever turns it on. Turning it off is a different button in a different place. */
async function engage() {
  await post('/api/killswitch/engage', { reason: 'Manual dashboard kill switch engaged' }, 'Nothing was stopped. Run: npx haltwing kill');
  refresh();
}

/** Shows every argument of a call that is too long for its card. The card says what they add up to, and is signed. */
async function showWhole(card) {
  const a = card.approval;
  let call = null;
  try {
    const res = await fetch('/api/approvals/' + encodeURIComponent(a.id) + '/call', { signal: AbortSignal.timeout(10000) });
    if (res.ok) call = (await res.json()).call;
  } catch {
    // Said below.
  }
  if (typeof call !== 'string') return tell("Can't get the whole call. If it isn't waiting any more, it can't be read.");
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', utf8(call)));
  const fingerprint = [...hash].map(b => b.toString(16).padStart(2, '0')).join('').slice(0, 16);
  if (!a.redactedArgs.endsWith(' Fingerprint: ' + fingerprint)) return tell("That answer doesn't belong to this card, so it isn't shown. Deny the call.");
  change(() => {
    card.text.textContent = shown(a.redactedArgs.split('\\n\\nArguments:\\n')[0] + '\\n\\nThe whole call:\\n' + call);
    card.text.className = 'whole';
    card.more.hidden = true;
  });
}

function askReset(open) {
  confirming = open;
  change(renderKill);
}

async function reset() {
  if (!signKey) return;
  const clearedAt = new Date().toISOString();
  const answer = await post('/api/killswitch/reset', { clearedAt, signature: await sign('haltwing-reset-v1\\n' + clearedAt) }, 'The kill switch is still on.');
  if (answer && answer.next) tell(answer.next, 60000);
  askReset(false);
  refresh();
}

/** Characters that change what you read without being seen are written out, as in \\u202E. */
function shown(value) {
  return String(value).replace(/(?![\\n\\t])[\\p{Cc}\\p{Cf}\\p{Cs}\\p{Zl}\\p{Zp}\\u034F\\u115F\\u1160\\u2800\\u3164\\uFFA0]|[\\u{E0100}-\\u{E01EF}]/gu,
    c => '\\\\u' + c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0'));
}

function el(tag, className, text, ...children) {
  const node = document.createElement(tag);
  node.className = className;
  if (text) node.textContent = shown(text);
  node.append(...children);
  return node;
}

/** Only touches the page if something is different, so text you selected stays selected. */
function put(node, key, value) {
  if (node[key] !== value) node[key] = value;
}

const RESULTS = { approved: 'APPROVED', denied: 'DENIED', killed: 'KILLED', timed_out: 'TIMED OUT, SO IT WAS REFUSED' };

const LOOKS = { 'LOOKS DANGEROUS': 'danger', 'CHECK FIRST': 'check', 'LOOKS ROUTINE': 'routine' };

/** What the proxy worked out about a call, or null if it doesn't say. Another proxy may run another version. */
function helpOf(a) {
  const h = a.help;
  if (!h || !LOOKS[h.verdict] || !Array.isArray(h.recent)) return null;
  return ['does', 'undo', 'approveIf', 'asked'].every(key => typeof h[key] === 'string') ? h : null;
}

/** Text in double quotes is a name from the call, so it looks different from Haltwing's own words. */
function withNames(text) {
  return text.split('"').map((part, i) => i % 2 ? el('span', 'name', '"' + part + '"') : el('span', '', part));
}

function helpNode(h, id) {
  const fact = (label, ...value) => [el('dt', '', label), el('dd', '', '', ...value)];
  const recent = h.recent.filter(c => c && c.tool).map(c => el('div', 'muted', c.tool + ', ' + c.when + ', ' + c.went));
  return el('div', 'help', '',
    el('div', 'approval-head', '', el('span', 'verdict', h.verdict), el('span', 'muted', id)),
    el('p', 'does', '', ...withNames(h.does)),
    ...(h.more ? [el('p', 'more', h.more)] : []),
    el('dl', 'facts', '',
      ...fact('Can you undo it?', el('b', '', h.undo)),
      ...fact('Just before this', el('div', '', h.asked), ...recent),
      ...fact('Approve only if', el('b', '', h.approveIf))));
}

function addCard(a) {
  const card = { approval: a, busy: false, result: '', stopped: '', doneAt: 0 };
  const button = (label, className, decision) => {
    const node = el('button', 'btn ' + className, label);
    node.onclick = () => decide(card, decision);
    return node;
  };
  card.approve = button('APPROVE ONCE', 'btn-approve', 'approved');
  card.deny = button('DENY', 'btn-deny', 'denied');
  card.kill = button('KILL AGENT', 'btn-kill', 'killed');
  card.more = el('button', 'btn', 'SHOW WHOLE CALL');
  card.more.hidden = !/ Fingerprint: [0-9a-f]{16}$/.test(a.redactedArgs);
  card.more.onclick = () => showWhole(card);
  card.text = el('pre', '', a.redactedArgs);
  card.outcome = el('span', 'result', '');
  const severity = String(a.severity);
  const help = helpOf(a);
  card.look = 'approval-card' + (help ? ' ' + LOOKS[help.verdict] : '');
  card.sentence = el('p', '', '');
  card.node = el('div', card.look, '',
    el('div', 'top', '',
      ...(help ? [helpNode(help, a.id)] : []),
      el('div', 'end', '', el('b', '', 'STOPPED'), card.sentence)),
    el('div', 'approval-head', '',
      el('div', '', '',
        el('span', 'sev-' + severity, '[' + severity.toUpperCase() + ']'), ' Agent ', el('b', '', a.agentId), ' → tool ', el('b', '', a.toolName), ' on ', el('b', '', a.serverId)),
      ...(help ? [] : [el('div', 'muted', a.id)])),
    el('div', 'muted', a.ruleDescription),
    card.text,
    el('div', 'actions', '', card.approve, card.deny, card.kill, card.more, card.outcome));
  cards.set(a.id, card);
  // Always at the end, whatever its date, because the ones above may be under someone's pointer.
  $('pending').append(card.node);
}

/** Only says that a call was stopped if the proxy that held it says so. */
function finish(card, settled) {
  card.result = RESULTS[settled?.status] || 'NO LONGER WAITING';
  card.stopped = typeof settled?.stopped === 'string' ? shown(settled.stopped) : '';
  card.doneAt = performance.now();
}

function renderCard(card) {
  const over = card.busy || Boolean(card.result);
  put(card.node, 'className', card.look + (card.result ? ' done' : '') + (card.stopped ? ' stopped' : ''));
  put(card.sentence, 'textContent', card.stopped);
  put(card.outcome, 'textContent', card.result || (silent.includes(card.approval.serverId) ? "ITS PROXY ISN'T ANSWERING" : ''));
  put(card.approve, 'disabled', over || !signKey || !stats || stats.killed);
  put(card.deny, 'disabled', over);
  put(card.kill, 'disabled', over);
}

/** A decided card stays where it is, so that nothing moves up under the pointer. */
function renderCards(pending, history) {
  const waiting = new Set(pending.map(a => a.id));
  for (const a of pending) {
    const card = cards.get(a.id);
    if (!card) addCard(a);
    else if (card.result === 'NO LONGER WAITING') card.result = ''; // Its proxy was just slow to answer.
  }
  const now = performance.now();
  for (const [id, card] of cards) {
    const settled = history.find(a => a.id === id);
    // A proxy that hangs still holds its calls, so nothing is known to be over yet.
    const unknown = !settled && silent.includes(card.approval.serverId);
    if (!waiting.has(id) && !card.result && !card.busy && !unknown) finish(card, settled);
    const age = card.result ? now - card.doneAt : 0;
    if (!waiting.has(id) && card.result && age > (pointerOnCards ? KEEP_DONE_MAX_MS : card.stopped ? KEEP_STOPPED_MS : KEEP_DONE_MS)) {
      card.node.remove();
      cards.delete(id);
      for (const button of [card.approve, card.deny, card.kill, card.more]) movedAt.delete(button);
    } else {
      renderCard(card);
    }
  }
  put($('no-pending'), 'hidden', cards.size > 0);
}

function renderNote() {
  const standing = !online
    ? "Can't reach Haltwing. What you see here is out of date. Is the AI app still running?"
    : !operator
      ? 'No operator passcode yet, so calls can only be denied. Run: haltwing passcode'
      : passcodeChanged
        ? 'The passcode was changed, but this proxy still expects the old one. Quit and reopen your AI apps.'
      : signKey ? '' : 'Locked. Enter your passcode to approve calls or reset the kill switch.';
  put($('note'), 'textContent', message && performance.now() < messageUntil ? message : standing);
}

function renderKill() {
  const killed = Boolean(stats && stats.killed);
  if (!killed) confirming = false;
  put($('status-pill'), 'textContent', !online ? 'NO CONNECTION' : killed ? 'KILLED' : 'ARMED');
  put($('status-pill'), 'className', 'pill ' + (!online ? 'pill-lost' : killed ? 'pill-killed' : 'pill-armed'));
  // A cap that tripped here may have stopped only this one, and then the button still has something to do.
  const allStopped = killed && online && everyoneStopped;
  put($('kill-btn'), 'textContent', allStopped ? 'KILL SWITCH IS ON' : 'ENGAGE GLOBAL KILL SWITCH');
  put($('kill-btn'), 'disabled', allStopped);
  put($('killed'), 'hidden', !killed);
  put($('kill-reason'), 'textContent', killed ? 'Why: ' + shown(stats.killReason || 'no reason given') + (notStopped ? '\\n' + notStopped + ' Quit the apps that use them.' : '') : '');
  put($('reset-ask'), 'hidden', confirming);
  put($('reset-confirm'), 'hidden', !confirming);
  put($('reset-btn'), 'disabled', !signKey);
  put($('reset-how'), 'textContent', signKey ? '' : 'Unlock with your passcode first, or run: npx haltwing reset');
}

function esc(s) {
  return shown(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

let auditHtml = '';
function renderAudit(audit) {
  const html = !audit.length
    ? '<div class="empty" style="border:none;">No audit events recorded yet.</div>'
    : audit.map(e => \`
        <div class="log-row">
          <div class="muted">\${esc(e.timestamp.slice(11,19))}</div>
          <div>\${esc(e.event)}</div>
          <div class="dec-\${esc(e.decision)}">\${esc(e.decision)}</div>
          <div class="muted" style="overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">\${esc(JSON.stringify(e.details))}</div>
        </div>
      \`).join('');
  if (html !== auditHtml) $('audit').innerHTML = auditHtml = html;
}

function render(data) {
  if (stats && stats.killReason !== data.stats.killReason) confirming = false;
  stats = data.stats;
  operator = data.operator;
  passcodeChanged = Boolean(data.passcodeChanged);
  silent = data.silent || [];
  everyoneStopped = Boolean(data.everyoneStopped);
  notStopped = data.notStopped || '';
  // Unlocked for a passcode that this proxy doesn't take.
  if (signKey && operator?.publicKey !== signKeyFor) {
    signKey = null;
    clearTimeout(relockTimer);
  }
  put($('lock'), 'hidden', !operator || Boolean(signKey));
  put($('relock'), 'hidden', !signKey);
  renderNote();
  renderKill();
  put($('spend-hr'), 'textContent', '$' + stats.spendHourUsd.toFixed(4) + ' / $' + stats.maxSpendHourUsd.toFixed(2));
  put($('spend-day'), 'textContent', '$' + stats.spendDayUsd.toFixed(4) + ' / $' + stats.maxSpendDayUsd.toFixed(2));
  put($('cnt-allow'), 'textContent', String(stats.totalAllowed));
  put($('cnt-block'), 'textContent', String(stats.totalBlocked));
  renderCards(data.pending, data.history);
  renderAudit(data.audit);
}

async function refresh() {
  const mine = ++asked;
  let data = null;
  try {
    const res = await fetch('/api/state', { signal: AbortSignal.timeout(5000) });
    if (res.ok) data = await res.json();
  } catch {
    // Shown as no connection.
  }
  // An answer that was on its way while something was decided would bring the old state back.
  if (mine <= ignoreUpTo) return;
  ignoreUpTo = mine;
  online = data !== null;
  change(() => {
    if (data) render(data);
    else {
      renderNote();
      renderKill();
    }
  });
}

async function poll() {
  await refresh();
  setTimeout(poll, 500);
}

$('lock').onsubmit = unlock;
$('relock').onclick = lock;
$('kill-btn').onclick = engage;
$('reset-btn').onclick = () => askReset(true);
$('reset-no').onclick = () => askReset(false);
$('reset-yes').onclick = reset;
$('pending').onpointerenter = () => { pointerOnCards = true; };
$('pending').onpointerleave = () => { pointerOnCards = false; };
poll();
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
const OTHER_PASSCODE = "The passcode was changed, but the proxy that holds this still expects the old one. Quit and reopen your AI apps.";
const NOT_FOUND = "Approval not found or already resolved";
const NO_ANSWER = "The proxy that may hold this call isn't answering, so nothing was approved. Try again when it does.";

/** Whoever approved this through another proxy was told by now that it failed, so it must not go through any more. */
function refuseIfLate(req: http.IncomingMessage): void {
  const deadline = req.headers[DEADLINE_HEADER];
  if (deadline !== undefined && !(Date.now() < Number(deadline))) throw new HttpError(409, NO_ANSWER);
}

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
    if (!accepted()) throw new HttpError(401, operator.wasReplaced() ? OTHER_PASSCODE : BAD_SIGNATURE);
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
      const silentServers: string[] = [];
      if (!fromPeer && peers) {
        for (const { peer: { serverId }, status, body } of await peers.ask("/api/state")) {
          const peer = body as PeerState | null;
          if (status === NO_REPLY) silentServers.push(serverId);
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
      sendJson(res, 200, {
        stats, pending, history, audit: recent, operator: operator.record(),
        passcodeChanged: operator.wasReplaced(), silent: silentServers,
        everyoneStopped: fs.existsSync(userKillFile()), notStopped: killProblem(),
      });
      return;
    }

    const callMatch = url.pathname.match(/^\/api\/approvals\/([^/]+)\/call$/);
    if (req.method === "GET" && callMatch) {
      const call = airlock.wholeCall(decodeId(callMatch[1]));
      if (call !== undefined) return sendJson(res, 200, { call });
      const replies = fromPeer || !peers ? [] : await peers.ask(url.pathname, {}, 5000);
      const owner = replies.find((r) => r.status === 200);
      return sendJson(res, owner ? 200 : 404, owner?.body ?? { error: NOT_FOUND });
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
      const decidedBy = typeof body.decidedBy === "string" ? body.decidedBy : "operator:dashboard";
      const held = airlock.listPending().find((a) => a.id === id);
      if (!held && !fromPeer) {
        const replies = (await peers?.decide(url.pathname, { method: "POST", body: JSON.stringify(body) })) ?? [];
        const owner = replies.find((r) => r.status !== 404 && r.status !== NO_REPLY);
        if (decision === "killed" && owner?.status !== 200) {
          // The call is over, or its proxy hangs. Whoever pressed this wants everything to stop all the same.
          airlock.decideFromChat(id, decision, decidedBy);
          return sendJson(res, 200, { id, status: "killed" });
        }
        if (owner) return sendJson(res, owner.status, owner.body);
        if (replies.some((r) => r.status === NO_REPLY)) throw new HttpError(409, NO_ANSWER);
      }
      if (held && decision === "approved") {
        if (circuit.isKillSwitchEngaged()) throw new HttpError(409, KILLED_MESSAGE);
        requireOperator(() => operator.verify(approvalMessage(held), body.signature));
        refuseIfLate(req);
      }
      const updated = airlock.decide(id, decision, decidedBy);
      if (!updated) throw new HttpError(404, NOT_FOUND);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(updated));
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/killswitch/engage") {
      const body = await readJsonBody(req);
      const reason = typeof body.reason === "string" ? body.reason : "Engaged via API";
      killByPerson(circuit, reason);
      audit.tryLog("KILLSWITCH_ENGAGED", "BLOCK", { reason });
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, stats: currentStats() }));
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/killswitch/reset") {
      const { clearedAt, signature } = (await readJsonBody(req)) as { clearedAt?: string; signature?: string };
      // Dated ahead, it would also clear kills that haven't happened yet.
      const dated = typeof clearedAt === "string" && Date.parse(clearedAt) < Date.now() + 5000;
      // Only a kill of the whole user reached these.
      const elsewhere = fs.existsSync(userKillFile()) ? proxiesElsewhere(operator.file) : [];
      const others = proxiesWithOtherPasscode(operator);
      if (others.length > 0) throw new HttpError(409, stillOtherPasscode(others));
      requireOperator(() => dated && circuit.resetKillSwitch({ clearedAt, signature }));
      audit.tryLog("KILLSWITCH_RESET", "ALLOW", { clearedAt });
      const cap = orElse(null, () => usedUpCap(circuit.limits, audit));
      const next = [
        ...(cap ? [`The kill switch is off, but ${cap}`] : []),
        ...(elsewhere.length > 0 ? [`Still stopped, because of another passcode: ${elsewhere.map((r) => r.serverId).join(", ")}. Reset them in their own console.`] : []),
      ];
      return sendJson(res, 200, { ok: true, stats: currentStats(), next: next.join(" ") });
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
            if (fromPeer) throw new HttpError(404, NOT_FOUND);
            const headers = Object.fromEntries(
              ["content-type", "x-slack-request-timestamp", "x-slack-signature"].map((h) => [h, String(req.headers[h] ?? "")]),
            );
            const replies = (await peers?.decide(url.pathname, { method: "POST", body: rawBody, headers })) ?? [];
            const owner = replies.find((r) => r.status === 200);
            if (owner) return sendJson(res, 200, owner.body);
            if (action !== "killed" && replies.some((r) => r.status === NO_REPLY)) {
              return sendJson(res, 200, { replace_original: false, response_type: "ephemeral", text: NO_ANSWER });
            }
          }
          if (action === "approved") refuseIfLate(req);
          if (airlock.decideFromChat(approvalId, action, actor) === "applied") {
            const stopped = airlock.stoppedText(approvalId);
            sendJson(res, 200, {
              replace_original: true,
              text: `HALTWING AIRLOCK: *${action.toUpperCase()}* by ${actor} (\`${approvalId}\`)${stopped ? `\n*STOPPED.* ${forSlack(stopped, 300)}` : ""}`,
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
