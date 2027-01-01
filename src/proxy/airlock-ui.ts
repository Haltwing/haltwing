import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import type { AuditLogger } from "../audit/logger.js";
import { forSlack, type ApprovalAirlock } from "../shields/approval.js";
import { usedUpCap, type CircuitBreakerShield } from "../shields/circuit-breaker.js";
import { killByPerson, killProblem } from "../shields/kill.js";
import { scanMcpJsonPayload } from "../shields/scanner.js";
import { approvalMessage, type OperatorGate } from "../shields/operator.js";
import { askForReset, BY_PERSON, resetByPerson } from "../shields/person.js";
import { noteUrl, proxiesElsewhere, proxiesWithOtherPasscode, stillOtherPasscode, userKillFile } from "../shields/running.js";
import type { AuditEntry, PendingApproval } from "../types.js";
import { closeServer, isAllowedOrigin, isLocalHost, listenOnFreePort, sendJson, takeOverPort } from "./local-http.js";
import type { Team } from "../team/rules.js";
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
<title>Haltwing</title>
<link id="icon" rel="icon" href="data:," />
<style>
  /* Host Grotesk, Copyright 2023 The Host Grotesk Project Authors, SIL Open Font License 1.1 (LICENSE-HostGrotesk.txt). Basic Latin only. */
  @font-face {
    font-family: "Host Grotesk"; font-weight: 400 700; font-display: block;
    src: url(data:font/woff2;base64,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) format("woff2");
  }
  :root {
    /* The same as in apps/web/src/app/globals.css. Hold means one thing: this waits for you. */
    --bg: #02070a; --panel: #0a161d; --raised: #142733; --line: #1f3845; --line-strong: #456577;
    --text: #f6fbfd; --muted: #afc3cf; --dim: #8ca3b0;
    --red: #ff4b62; --hold: #fc734d; --green: #1ccf8a;
    /* Behind white text. */
    --red-solid: #d92d2a; --green-solid: #0a8553;
    --ease: cubic-bezier(0.23, 1, 0.32, 1);
    color-scheme: dark;
  }
  * { box-sizing: border-box; }
  [hidden] { display: none !important; }
  body {
    margin: 0; background: var(--bg); color: var(--text);
    font: 16px/1.55 "Host Grotesk", system-ui, sans-serif;
    -webkit-font-smoothing: antialiased;
  }
  h1, h2, h3, p, dl, dd { margin: 0; }
  h1, h2 { font-weight: 400; letter-spacing: -0.035em; line-height: 1.08; text-wrap: balance; }
  b { font-weight: 600; }
  code, pre, .code { font: 12.5px/1.6 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-variant-ligatures: none; }
  :focus-visible { outline: 2px solid var(--text); outline-offset: 2px; }
  .shell { width: 100%; max-width: 1248px; margin: 0 auto; padding: 0 clamp(16px, 4vw, 40px); }
  .muted { color: var(--muted); }
  .small { font-size: 14px; line-height: 1.45; }

  .btn {
    display: inline-flex; min-height: 40px; align-items: center; justify-content: center; gap: 8px;
    white-space: nowrap; border: 0; border-radius: 999px; padding: 0 20px; cursor: pointer;
    font: 500 14px/1.4 "Host Grotesk", system-ui, sans-serif; color: var(--text);
    background: rgb(255 255 255 / 0.08); box-shadow: inset 0 0 0 1px rgb(255 255 255 / 0.12);
    transition: transform 160ms var(--ease), background-color 150ms ease, filter 150ms ease, opacity 150ms ease;
  }
  .btn:hover { background: rgb(255 255 255 / 0.14); }
  .btn:active:not(:disabled) { transform: scale(0.97); }
  .btn:disabled, .btn.moving { opacity: 0.5; cursor: not-allowed; }
  .btn-main { background: var(--text); color: var(--bg); box-shadow: none; }
  .btn-main:hover { background: #fff; }
  .btn-approve { background: var(--green-solid); color: #fff; box-shadow: none; }
  .btn-deny, .btn-stop { background: var(--red-solid); color: #fff; box-shadow: none; }
  .btn-approve:hover { background: var(--green-solid); filter: brightness(1.1); }
  .btn-deny:hover, .btn-stop:hover { background: var(--red-solid); filter: brightness(1.1); }
  /* Only an outline next to Deny: it stops every agent, so the two must not look alike. */
  .btn-kill { background: transparent; color: var(--red); box-shadow: inset 0 0 0 1px rgb(255 75 98 / 0.7); }
  .btn-kill:hover { background: rgb(255 75 98 / 0.1); }

  header { position: sticky; top: 0; z-index: 2; border-bottom: 1px solid rgb(255 255 255 / 0.08); background: rgb(2 7 10 / 0.8); backdrop-filter: blur(24px); }
  header .shell { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 24px; min-height: 68px; padding-block: 12px; }
  .brand { display: flex; align-items: center; gap: 10px; font-size: 18px; font-weight: 500; letter-spacing: -0.025em; }
  .brand svg { height: 18px; }
  .pill { display: flex; align-items: center; gap: 8px; font-size: 14px; }
  .pill::before { content: ""; width: 8px; height: 8px; border-radius: 50%; background: var(--green); }
  .pill-killed::before { background: var(--red); }
  .pill-lost::before { background: var(--red); }
  header .actions { display: flex; gap: 8px; margin-left: auto; }

  .killed { background: var(--red-solid); color: #fff; font-weight: 500; }
  .killed .shell { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px 24px; padding-block: 16px; }
  .killed .why { display: flex; align-items: center; gap: 16px; min-width: 0; flex: 1 1 320px; }
  .killed svg { height: 36px; flex: none; }
  .killed h2 { font-size: 18px; font-weight: 700; letter-spacing: 0; line-height: 1.5; }
  .killed p, .killed .shell > div { overflow-wrap: anywhere; min-width: 0; }
  .killed .actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 12px; }
  .killed code { font-weight: 600; }
  .killed .btn { color: #fff; background: transparent; box-shadow: inset 0 0 0 1px #fff; }
  .killed .btn:hover { background: rgb(255 255 255 / 0.1); }
  .killed .btn-main, .killed .btn-main:hover { background: #fff; color: var(--bg); }

  main.shell { padding-block: 32px 96px; }
  #note { margin-bottom: 24px; border: 1px solid rgb(252 115 77 / 0.5); border-radius: 10px; background: rgb(252 115 77 / 0.1); padding: 12px 16px; overflow-wrap: anywhere; }
  .columns { display: grid; grid-template-columns: minmax(0, 7fr) minmax(0, 4fr); gap: 20px 24px; align-items: start; }
  #waiting { grid-column: 1 / -1; font-size: 36px; }
  aside { display: grid; gap: 16px; }
  .panel { border-radius: 18px; background: var(--panel); padding: 24px; }
  .panel h2 { font-size: 20px; letter-spacing: -0.025em; line-height: 1.3; }

  /* Locked must be seen from the corner of an eye, above all while a call waits. */
  .lockbox { border: 1px solid rgb(252 115 77 / 0.35); padding: 23px; }
  .lockbox.urgent { border-color: var(--hold); background: #1b1211; box-shadow: 0 0 0 4px rgb(252 115 77 / 0.14); }
  .lockbox h2 { display: flex; align-items: center; gap: 10px; }
  .lockbox h2 svg { flex: none; width: 20px; height: 20px; margin-left: -2.5px; color: var(--hold); }
  .lockbox.fine { border-color: transparent; }
  .lockbox.fine h2 svg { color: var(--green); }
  .lockbox p { margin-top: 8px; }
  .lockbox code { display: block; margin-top: 16px; border-radius: 10px; background: var(--bg); padding: 10px 14px; user-select: all; }
  .lock { display: flex; gap: 8px; margin-top: 16px; }
  .lock input {
    flex: 1; min-width: 0; min-height: 40px; border: 1px solid var(--line-strong); border-radius: 10px;
    background: var(--bg); color: var(--text); padding: 0 12px; font: inherit;
  }
  .lock input::placeholder { color: var(--dim); }
  .lock.wrong input { border-color: var(--red); }
  .stay { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 8px; margin-top: 12px; }
  .stay select { min-height: 32px; border: 1px solid var(--line-strong); border-radius: 10px; background: var(--bg); color: var(--text); padding: 0 8px; font: inherit; }
  .lockbox .error { color: var(--red); font-weight: 600; margin-top: 10px; }

  .spend { margin-top: 20px; }
  .spend + .spend { margin-top: 24px; }
  .spend > div:first-child { display: flex; justify-content: space-between; align-items: baseline; gap: 16px; font-variant-numeric: tabular-nums; }
  .bar { height: 8px; margin-top: 10px; border-radius: 999px; overflow: hidden; background: rgb(255 255 255 / 0.1); }
  .bar > div { height: 100%; border-radius: 999px; background: var(--text); }
  .bar > .most { background: var(--hold); }
  .bar > .full { background: var(--red); }
  .counts { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; margin-top: 28px; border-top: 1px solid rgb(255 255 255 / 0.08); padding-top: 20px; }
  .counts > div { display: flex; flex-direction: column; justify-content: space-between; }
  .counts dd { margin-top: 4px; font-size: 24px; letter-spacing: -0.035em; line-height: 1.08; }
  #team { margin-top: 16px; }
  #passes:not([hidden]) { display: flex; flex-wrap: wrap; align-items: center; gap: 12px; margin-bottom: 20px; }

  #pending { min-width: 0; }
  .empty { border-radius: 18px; background: var(--panel); padding: 24px; color: var(--muted); }
  .approval-card {
    position: relative; overflow: clip; border: 1px solid var(--hold); border-radius: 18px; background: var(--raised);
    padding: 20px; box-shadow: 0 1px 0 rgb(255 255 255 / 0.08) inset, 0 32px 64px -16px rgb(0 0 0 / 0.65), 0 8px 20px -8px rgb(0 0 0 / 0.5);
    overflow-wrap: anywhere; transition: border-color 300ms ease;
  }
  .approval-card + .approval-card { margin-top: 16px; }
  .now { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 0 24px; align-items: start; }
  .verdict { display: inline-block; border-radius: 6px; background: var(--red-solid); color: #fff; padding: 4px 10px; font-size: 14px; line-height: 20px; font-weight: 700; letter-spacing: 0.025em; }
  .check .verdict { background: var(--hold); color: var(--bg); }
  .routine .verdict { background: var(--green-solid); }
  .does { margin-top: 12px; font-size: 20px; line-height: 1.38; font-weight: 600; letter-spacing: -0.025em; }
  .name { border-radius: 4px; background: rgb(255 255 255 / 0.12); padding: 0 4px; }
  .more { margin-top: 6px; color: var(--hold); font-size: 14px; font-weight: 600; }
  .clock { text-align: right; font-size: 14px; line-height: 1.3; color: var(--muted); }
  .clock b { display: block; color: var(--text); font-size: 52px; line-height: 1; font-weight: 600; letter-spacing: -0.04em; font-variant-numeric: tabular-nums; margin-bottom: 4px; }
  .clock.soon b { color: var(--red); }
  .facts { display: grid; grid-template-columns: 136px 1fr; gap: 6px 16px; margin-top: 16px; font-size: 14px; line-height: 1.43; }
  .facts dt { color: var(--muted); }
  .call { margin-top: 16px; border-top: 1px solid rgb(255 255 255 / 0.08); padding-top: 16px; }
  .call-head { display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between; gap: 4px 16px; }
  .call-head h3 { font-size: 16px; font-weight: 500; }
  .plain h3 { font-size: 20px; letter-spacing: -0.025em; line-height: 1.38; }
  .call-head code, .plain code { font-size: 0.92em; }
  .sev { font-size: 14px; font-weight: 600; color: var(--muted); }
  .sev-critical { color: var(--red); }
  .sev-high { color: var(--hold); }
  .sev-medium { color: var(--text); }
  .approval-card pre { margin: 14px 0 0; border-radius: 10px; background: var(--bg); padding: 12px 14px; white-space: pre-wrap; overflow-wrap: anywhere; }
  pre.whole { max-height: 50vh; overflow-y: auto; }
  .whole-btn { margin-top: 12px; min-height: 34px; padding: 0 16px; }
  .act { margin-top: 16px; }
  .buttons { display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; }
  .hint { margin-top: 12px; font-size: 14px; line-height: 1.45; color: var(--muted); }
  .hint.warn { color: var(--hold); font-weight: 600; }
  .drain { position: absolute; inset: auto 0 0; height: 3px; background: var(--line); }
  .drain > div { height: 100%; background: var(--hold); transform-origin: left; animation: drain linear both; }
  @keyframes drain { to { transform: scaleX(0); } }

  /* What became of the call covers the whole card, starting from the button that was pressed. */
  .result {
    position: absolute; inset: 0; z-index: 1; display: grid; place-content: center; justify-items: center; gap: 14px;
    padding: 24px; text-align: center; background: var(--tint); color: var(--tone); visibility: hidden;
  }
  .settled > .result { visibility: visible; }
  .result svg { width: 56px; height: 56px; }
  .result b { font-size: 48px; line-height: 1; letter-spacing: -0.04em; text-wrap: balance; }
  .result p { max-width: 30ch; color: var(--text); font-size: 18px; line-height: 1.4; font-weight: 500; text-wrap: balance; }
  .result p + p { max-width: 40ch; color: var(--muted); font-size: 14px; font-weight: 400; }
  .approval-card.settled { border-color: var(--tone); }
  .approved { --tone: var(--green); --tint: #061d18; }
  .denied { --tone: var(--red); --tint: #1d0c13; }
  .killed-one { --tone: var(--red-solid); --tint: var(--red-solid); }
  .killed-one > .result, .killed-one > .result p { color: #fff; }
  .timed_out, .gone { --tone: var(--muted); --tint: #0d1c25; }
  /* Deny closes like a gate: two halves that meet in the middle. */
  .gate { position: absolute; inset: 0; z-index: 1; visibility: hidden; }
  .denied.settled > .gate { visibility: visible; }
  .denied.settled > .result { background: none; }
  .gate i { position: absolute; left: 0; right: 0; height: 50%; background: var(--tint); }
  .gate i:first-child { top: 0; }
  .gate i:last-child { bottom: 0; }
  .settled .drain { display: none; }
  .busy .buttons .btn:disabled { opacity: 0.25; }
  .busy .buttons .btn.picked { opacity: 1; }

  /* Between the pointer and the buttons of the next card, until the pointer is gone. */
  .left { display: grid; place-content: center; height: 44px; margin-bottom: 16px; border: 1px dashed var(--line-strong); border-radius: 18px; color: var(--dim); font-size: 14px; }
  .missed { color: var(--text); }
  .missed b { display: block; font-size: 20px; letter-spacing: -0.025em; line-height: 1.38; }
  .missed .btn { margin-top: 16px; }
  /* The card on its way to the audit trail. */
  .flyer { position: fixed; z-index: 3; pointer-events: none; overflow: hidden; border-radius: 18px; background: var(--tint); box-shadow: inset 0 0 0 1px var(--tone), 0 24px 48px -16px rgb(0 0 0 / 0.7); }
  .flyer .result { visibility: visible; right: auto; background: var(--tint); }
  .flyer .log-row { position: absolute; bottom: 0; left: 0; background: var(--raised); }

  .log { margin-top: 64px; }
  .log > h2 { font-size: 30px; }
  .log > p { margin-top: 6px; }
  #audit { margin-top: 24px; border-radius: 18px; background: var(--panel); overflow: clip; }
  .log-row + .log-row { border-top: 1px solid rgb(255 255 255 / 0.06); }
  .log-row summary {
    display: grid; grid-template-columns: 116px minmax(0, 1.2fr) minmax(0, 1.4fr) minmax(0, 0.8fr) 16px; gap: 0 16px; align-items: center;
    padding: 12px 20px; font-size: 14px; line-height: 1.43; cursor: pointer; list-style: none;
  }
  .log-row summary::-webkit-details-marker { display: none; }
  .log-row summary:hover { background: rgb(255 255 255 / 0.04); }
  .log-row summary > * { overflow-wrap: anywhere; }
  .log-row time { font-variant-numeric: tabular-nums; color: var(--muted); }
  .log-row summary > svg { width: 12px; color: var(--dim); transition: transform 160ms var(--ease); }
  .log-row[open] summary > svg { transform: rotate(90deg); }
  .dec { font-weight: 600; }
  .dec-ALLOW { color: var(--green); }
  .dec-BLOCK { color: var(--red); }
  .dec-HOLD { color: var(--hold); }
  .entry { background: rgb(2 7 10 / 0.6); padding: 20px; }
  .entry pre { margin: 0 0 12px; white-space: pre-wrap; overflow-wrap: anywhere; }
  .entry dl { display: grid; grid-template-columns: 120px 1fr; gap: 4px 16px; word-break: break-all; }
  .entry dt { color: var(--dim); }

  @media (max-width: 900px) {
    .columns { display: flex; flex-direction: column; align-items: stretch; }
    aside { display: contents; }
    #waiting { order: 0; }
    .lockbox { order: 1; }
    #pending { order: 2; }
    .totals { order: 3; }
  }
  @media (max-width: 640px) {
    header .shell { min-height: 57px; padding-block: 8px; gap: 8px 14px; }
    header .shell { gap: 8px 12px; }
    header .btn { padding: 0 13px; font-size: 13px; }
    header .actions { gap: 6px; }
    .pill { gap: 6px; font-size: 13px; }
    main.shell { padding-block: 24px 72px; }
    .lockbox h2 { font-size: 18px; }
    #waiting { font-size: 30px; }
    .panel { padding: 20px; }
    .lockbox { padding: 19px; }
    .approval-card { padding: 16px; }
    .now { gap: 0 12px; }
    .now > .does, .now > .more { grid-column: 1 / -1; }
    .clock b { font-size: 44px; margin-bottom: 2px; }
    .result b { font-size: 38px; }
    .facts { grid-template-columns: 1fr; gap: 0; }
    .facts dd { margin-bottom: 8px; }
    .buttons { grid-template-columns: 1fr 1fr; }
    .buttons .btn { min-height: 48px; }
    .buttons > .wide { grid-column: 1 / -1; }
    .log { margin-top: 48px; }
    .log-row summary { grid-template-columns: minmax(0, 1fr) auto 12px; gap: 2px 12px; padding: 12px 16px; }
    .log-row summary > .dec { order: -1; }
    .log-row summary > .subject { order: 1; grid-column: 1 / -1; }
    .log-row summary > .agent { order: 2; grid-column: 1 / -1; }
    .entry { padding: 16px; }
    .entry dl { grid-template-columns: 1fr; gap: 0; }
    .entry dd { margin-bottom: 8px; }
  }
  @media (prefers-reduced-motion: reduce) { .btn, .approval-card, .log-row summary > svg { transition: none; } }
</style>
</head>
<body>
<svg width="0" height="0" style="position:absolute" aria-hidden="true">
  <symbol id="wings" viewBox="0 0 86 64"><path id="wing" fill="currentColor" d="M12 53 34.5 59 39 64H16.5zM2.5 31 31 45.5 37 56 8 47zM0 0 25.5 20 35 43.5 4 23z" /><use href="#wing" transform="matrix(-1 0 0 1 86 0)" /></symbol>
  <svg id="arrow" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="m4 2 4 4-4 4" /></svg>
</svg>
<header>
  <div class="shell">
    <h1 class="brand"><svg viewBox="0 0 86 64" aria-hidden="true"><use href="#wings" /></svg>Haltwing</h1>
    <span id="status-pill" class="pill" role="status">Armed</span>
    <div class="actions">
      <button id="relock" class="btn" hidden>Lock</button>
      <button id="kill-btn" class="btn btn-stop">Stop all agents</button>
    </div>
  </div>
</header>

<div id="killed" class="killed" role="alert" hidden>
  <div class="shell">
    <div class="why">
      <svg viewBox="0 0 86 64" aria-hidden="true"><use href="#wings" /></svg>
      <div>
        <h2 id="kill-title">The kill switch is on</h2>
        <p id="kill-reason"></p>
        <p id="kill-left" hidden></p>
      </div>
    </div>
    <div id="reset-ask" class="actions">
      <span id="reset-how" class="small" hidden>Or run <code>npx haltwing reset</code></span>
      <button id="reset-btn" class="btn">Reset kill switch</button>
    </div>
    <div id="reset-confirm" class="actions" hidden>
      <span>Agents will be able to act again.</span>
      <button id="reset-no" class="btn">Keep stopped</button>
      <button id="reset-yes" class="btn btn-main">Reset now</button>
    </div>
  </div>
</div>

<main class="shell">
  <p id="note" role="status" hidden></p>
  <p id="passes" class="small" hidden><span id="passes-text"></span> <button id="ask-again" class="btn">Ask again</button></p>
  <div class="columns">
    <h2 id="waiting" aria-live="polite">Nothing waiting</h2>
    <div id="pending"><div id="no-pending" class="empty">Calls that match an approval rule will stop here until you decide.</div></div>
    <aside>
      <section id="lockbox" class="panel lockbox" aria-labelledby="lock-title" hidden>
        <h2><svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><rect x="3.5" y="8.5" width="13" height="9" rx="2.5" /><path d="M6.5 8.5V6a3.5 3.5 0 0 1 7 0v2.5" /></svg><span id="lock-title">Locked</span></h2>
        <p id="lock-text" class="small muted"></p>
        <code id="lock-command" hidden>npx haltwing passcode</code>
        <form id="lock" class="lock">
          <input id="passcode" type="password" autocomplete="off" aria-label="Operator passcode" aria-describedby="lock-text lock-error" placeholder="Passcode" />
          <button class="btn btn-main">Unlock</button>
        </form>
        <p id="lock-error" class="error small" role="alert" hidden></p>
        <label id="stay-row" class="stay small muted" hidden>Ask for the passcode
          <select id="stay">
            <option value="0">Every time</option>
            <option value="10">After 10 minutes</option>
            <option value="30">After 30 minutes (suggested)</option>
            <option value="60">After 1 hour</option>
          </select>
        </label>
      </section>
      <section class="panel totals" aria-labelledby="spend">
        <h2 id="spend">Spend</h2>
        <div class="spend"><div><span class="small muted">This hour</span><span id="spend-hr"></span></div><div class="bar"><div id="bar-hr"></div></div></div>
        <div class="spend"><div><span class="small muted">Last 24 hours</span><span id="spend-day"></span></div><div class="bar"><div id="bar-day"></div></div></div>
        <dl class="counts">
          <div><dt class="small muted">Allowed calls</dt><dd id="cnt-allow">0</dd></div>
          <div><dt class="small muted">Blocked calls</dt><dd id="cnt-block">0</dd></div>
          <div><dt class="small muted">Errors, last 60s</dt><dd id="cnt-error">0</dd></div>
        </dl>
        <p id="team" class="small muted" hidden></p>
      </section>
    </aside>
  </div>
  <section id="trail" class="log" aria-labelledby="log">
    <h2 id="log">Audit trail</h2>
    <p class="small muted"><span id="log-about">Every decision gets logged here. Nothing yet.</span> To check the whole log, run <code>npx haltwing verify-audit</code></p>
    <div id="audit"></div>
  </section>
</main>
<script>
// A click only counts on a button that has been in its place this long. Otherwise the second half of
// a double-click, or a click on a card that just slid up, would decide a call nobody looked at.
// The kill switch is different: stopping everything a second too early or twice does no harm.
const STILL_MS = 800;
// Longer for a button that came to a pointer that didn't move, instead of the pointer to the button.
const UNDER_MS = 2000;
// Someone who just came to this window may still be typing for the one before it.
const KEYS_AFTER_MS = 1500;
// How long a result can be read before it moves into the audit trail, where it stays.
const SHOW_MS = { approved: 1500, denied: 2400, killed: 2400, timed_out: 4000, gone: 3000 };

let operator = null;
let signKey = null;
let signKeyFor = '';
let passcodeChanged = false;
/** Whether Touch ID is on, and why it can't be used right now. */
let touch = { on: false, problem: '' };
let resetting = false;
let silent = [];
let everyoneStopped = false;
let notStopped = '';
/** When the passcode was typed or last used, and how long the choice allowed then. */
let usedAt = 0;
let granted = 0;
/** The choice, if this browser doesn't save it. */
let unsavedStay = null;
let stats = null;
let online = true;
let confirming = false;
let message = '';
let lockError = '';
let waiting = [];
let polling = false;
let messageUntil = 0;
let asked = 0;
let ignoreUpTo = 0;
let pointerOnCards = false;
let countedAt = -Infinity;
let latestAudit = [];
let missed = [];
let emptyShows = '';
let pointer = null;
let pressedAt = null;
let focusedAt = performance.now();
// Since when the button that the keyboard is on has had its ring.
let ringAt = -Infinity;
// Movement that starts once the page has changed.
let later = [];
const cards = new Map();
const movedAt = new Map();
// Buttons that came to lie under the pointer, and where it was.
const under = new Map();
const unheard = new Set();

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
  const start = later;
  later = [];
  for (const [button, place] of places()) {
    if (before.get(button) === place) continue;
    movedAt.set(button, now);
    const box = button.getBoundingClientRect();
    if (pointer && pointer.x >= box.left && pointer.x <= box.right && pointer.y >= box.top && pointer.y <= box.bottom) under.set(button, pointer);
    else under.delete(button);
    button.classList.add('moving');
    for (const ms of [STILL_MS, UNDER_MS]) setTimeout(() => { if (!tooSoon(button, 20)) button.classList.remove('moving'); }, ms);
  }
  // Only now, so that nothing on its way is mistaken for a button in a new place.
  for (const move of start) move();
}

function tooSoon(button, early = 0) {
  return performance.now() - (movedAt.get(button) ?? -Infinity) < (under.has(button) ? UNDER_MS : STILL_MS) - early;
}

function pointerAt(event) {
  pointer = { x: event.clientX, y: event.clientY };
  for (const [button, was] of under) {
    if (Math.hypot(was.x - pointer.x, was.y - pointer.y) < 6) continue;
    under.delete(button);
    if (!tooSoon(button)) button.classList.remove('moving');
  }
}
document.addEventListener('pointermove', pointerAt, true);
document.addEventListener('pointerdown', pointerAt, true);

document.addEventListener('focusin', () => { ringAt = performance.now(); });

// Tab, Enter and Space are what can press a button. Everything else, and typing the passcode, works at once.
addEventListener('focus', () => { focusedAt = performance.now(); });
document.addEventListener('keydown', (event) => {
  if (!['Tab', 'Enter', ' '].includes(event.key) || event.metaKey || event.ctrlKey || event.altKey) return;
  const early = performance.now() - focusedAt < KEYS_AFTER_MS && !event.target.closest('input');
  // A key that is held down since then doesn't start to count either.
  if (!early && !(event.repeat && unheard.has(event.key))) return void unheard.delete(event.key);
  unheard.add(event.key);
  event.preventDefault();
}, true);
document.addEventListener('keyup', (event) => {
  if (unheard.delete(event.key)) event.preventDefault();
}, true);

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
  // A press with the keyboard has no number. It can only be on the button with the ring around it.
  if (!event.detail) under.delete(button);
  pressedAt = event.detail ? { x: event.clientX, y: event.clientY } : null;
  // Tab gets to the kill switch first, so Enter right after it would stop everything before anyone saw the ring.
  const unseen = button === $('kill-btn') && !event.detail && now - ringAt < STILL_MS;
  if (unseen || (button !== $('kill-btn') && (again || tooSoon(button)))) {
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
  lockError = '';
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
    usedAt = Date.now();
    granted = chosenStay();
  } catch (err) {
    // Stays until the next try, right under the box it is about.
    lockError = err.name === 'NotSupportedError' ? 'This browser is too old to sign approvals. Update it.' : err.message;
    change(renderLock);
  }
  input.value = '';
  refresh();
}

function lock() {
  signKey = null;
  refresh();
}

/** Minutes, or 0 for every time. Anything that isn't one of the choices counts as 30, so an hour is the most. */
function chosenStay() {
  let saved = unsavedStay;
  try { saved = saved || localStorage.getItem('haltwing:stay'); } catch { /* This browser keeps nothing. */ }
  return ['0', '10', '30', '60'].includes(saved) ? Number(saved) : 30;
}

function chooseStay(minutes) {
  unsavedStay = null;
  try { localStorage.setItem('haltwing:stay', minutes); } catch { unsavedStay = minutes; }
  change(renderLock);
}

/** A longer choice only counts from the next passcode on. A shorter one, made in another tab, counts at once. */
const stay = () => Math.min(granted, chosenStay());

/**
 * Compares clock times, because a timer stands still while the computer sleeps. "Every time" still leaves
 * 10 minutes to use the passcode that was just typed.
 */
const isOver = () => Boolean(signKey) && Date.now() - usedAt >= (stay() || 10) * 60000;

/** Whether something can be signed now. */
function unlocked() {
  if (isOver()) {
    lock();
    tell('This page locked itself. Enter your passcode again.');
  }
  return Boolean(signKey);
}

async function sign(message) {
  const key = signKey;
  usedAt = Date.now();
  if (stay() === 0) lock();
  const signature = await crypto.subtle.sign('Ed25519', key, utf8(message));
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
  if (card.busy || card.doneAt) return;
  const a = card.approval;
  const body = { decision };
  card.busy = true;
  card.picked = decision;
  card.pressed = pressedAt;
  change(() => renderCard(card));
  try {
    if (decision === 'approved') {
      if (!unlocked()) return;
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

/** Whether a finger can approve calls, and nobody unlocked this page instead. */
const takesFinger = () => touch.on && !touch.problem && !signKey;

/** Only opens the popup of macOS. The finger decides, not this page. */
async function askFinger(card) {
  if (card.busy || card.doneAt) return;
  card.busy = true;
  change(() => renderCard(card));
  await post('/api/approvals/' + encodeURIComponent(card.approval.id) + '/touch-id', {}, 'No popup was opened.');
  card.busy = false;
  change(() => renderCard(card));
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
  if (isOver()) return void unlocked();
  if (!signKey) {
    if (!touch.on || resetting) return;
    resetting = true;
    change(renderKill);
    const answer = await post('/api/killswitch/reset', { touchId: true }, 'The kill switch is still on.');
    if (answer && answer.next) tell(answer.next, 60000);
    resetting = false;
    change(renderKill);
    return refresh();
  }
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

const GONE = 'No longer waiting';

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

function factsNode(h) {
  const fact = (label, ...value) => [el('dt', '', label), el('dd', '', '', ...value)];
  const recent = h.recent.filter(c => c && c.tool).map(c => el('div', 'muted', c.tool + ', ' + c.when + ', ' + c.went));
  return el('dl', 'facts', '',
    ...fact('Can you undo it?', el('b', '', h.undo)),
    ...fact('Just before this', el('div', '', h.asked), ...recent),
    ...fact('Approve only if', el('b', '', h.approveIf)));
}

function addCard(a) {
  const card = { approval: a, busy: false, picked: '', pressed: null, settled: null, stopped: '', doneAt: 0, kind: '' };
  const button = (label, className, decision) => {
    const node = el('button', 'btn ' + className, label);
    node.onclick = () => decide(card, decision);
    return node;
  };
  card.approve = button('Approve once', 'btn-approve wide', 'approved');
  card.deny = button('Deny', 'btn-deny', 'denied');
  card.kill = button('Kill agent', 'btn-kill', 'killed');
  // Not the same button with another name, so that a click meant for this one can't approve anything.
  card.unlock = el('button', 'btn btn-main wide', 'Unlock to approve');
  card.unlock.onclick = () => $('passcode').focus();
  card.finger = el('button', 'btn btn-approve wide', 'Approve with Touch ID');
  card.finger.onclick = () => askFinger(card);
  card.more = el('button', 'btn whole-btn', 'Show whole call');
  card.more.hidden = !/ Fingerprint: [0-9a-f]{16}$/.test(a.redactedArgs);
  card.more.onclick = () => showWhole(card);
  card.text = el('pre', '', a.redactedArgs);
  card.hint = el('p', 'hint', '');
  card.time = el('b', '', '');
  card.clock = el('div', 'clock', '', card.time, 'left to answer');
  card.mark = el('span', '', '');
  card.words = [el('b', '', ''), el('p', '', ''), el('p', '', '')];
  card.panel = el('div', 'result', '', card.mark, ...card.words);
  card.panel.setAttribute('role', 'status');
  card.gate = el('div', 'gate', '', el('i', '', ''), el('i', '', ''));
  const severity = String(a.severity);
  const help = helpOf(a);
  card.look = 'approval-card' + (help ? ' ' + LOOKS[help.verdict] : '');
  const who = el('h3', '', a.agentId + ' wants to run ', el('code', '', a.toolName));
  // It runs down by itself. Its proxy keeps the time that counts.
  const [from, to] = [Date.parse(a.createdAt), Date.parse(a.expiresAt)];
  const drain = el('div', '', '');
  drain.style.animationDuration = Math.max(0, to - from) + 'ms';
  drain.style.animationDelay = Math.min(0, from - Date.now()) + 'ms';
  card.node = el('div', card.look, '',
    el('div', 'now' + (help ? '' : ' plain'), '',
      help ? el('div', '', '', el('span', 'verdict', help.verdict)) : who,
      card.clock,
      ...(help ? [el('p', 'does', '', ...withNames(help.does))] : []),
      ...(help && help.more ? [el('p', 'more', help.more)] : [])),
    ...(help ? [factsNode(help)] : []),
    el('div', 'call', '',
      el('div', 'call-head', '', ...(help ? [who] : []), el('span', 'sev sev-' + severity, severity.charAt(0).toUpperCase() + severity.slice(1))),
      el('p', 'small muted', a.ruleDescription + '. Server: ' + a.serverId + '. Call: ' + a.id),
      card.text, card.more),
    el('div', 'act', '', el('div', 'buttons', '', card.unlock, card.finger, card.approve, card.deny, card.kill), card.hint),
    el('div', 'drain', '', drain), card.gate, card.panel);
  cards.set(a.id, card);
  // Always at the end, whatever its date, because the ones above may be under someone's pointer.
  $('pending').append(card.node);
  later.push(() => enter(card));
}

/** "0:47", or "" if a proxy of another version doesn't say until when. */
function timeLeft(a) {
  const seconds = Math.max(0, Math.ceil((Date.parse(a.expiresAt) - Date.now()) / 1000));
  if (Number.isNaN(seconds)) return '';
  const two = (n) => String(n).padStart(2, '0');
  const [h, m, s] = [Math.floor(seconds / 3600), Math.floor(seconds / 60) % 60, seconds % 60];
  return h ? h + ':' + two(m) + ':' + two(s) : m + ':' + two(s);
}

/** Only says that a call was stopped if the proxy that held it says so. */
function finish(card, settled) {
  card.settled = settled || null;
  card.stopped = typeof settled?.stopped === 'string' ? shown(settled.stopped) : '';
  card.doneAt = performance.now();
}

/** ".killed" is the banner at the top. */
const cardKind = (card) => card.kind === 'killed' ? 'killed-one' : card.kind;
const cardClass = (card) => card.look + (card.busy ? ' busy' : '') + (card.kind ? ' settled ' + cardKind(card) : '');

function renderCard(card) {
  const over = card.busy || Boolean(card.doneAt);
  const killed = Boolean(stats && stats.killed);
  const hangs = silent.includes(card.approval.serverId);
  const left = timeLeft(card.approval);
  const finger = takesFinger();
  const asking = finger && card.touch === 'asking';
  put(card.node, 'className', cardClass(card));
  for (const [decision, button] of [['approved', card.approve], ['denied', card.deny], ['killed', card.kill]]) button.classList.toggle('picked', card.picked === decision);
  put(card.time, 'textContent', left);
  put(card.clock, 'hidden', !left);
  put(card.clock, 'className', 'clock' + (/^0:(0\\d|1[0-5])$/.test(left) ? ' soon' : ''));
  put(card.hint, 'className', 'hint' + (hangs ? ' warn' : ''));
  put(card.hint, 'textContent',
    hangs ? "Its proxy isn't answering."
    : killed ? 'The kill switch is on. Reset it if you want to approve this call.'
    : asking ? 'A popup on this Mac asks you now.'
    : finger && card.touch === 'enough' ? 'There were enough popups in the last minute, so this call waits here.'
    : touch.problem && !signKey ? touch.problem
    : !operator && !touch.on ? 'Set a passcode first if you want to approve this call.'
    : "If nobody answers, it's refused automatically.");
  put(card.unlock, 'hidden', Boolean(signKey) || killed || !operator || finger);
  put(card.finger, 'hidden', !finger);
  put(card.finger, 'disabled', over || asking || !stats || killed);
  put(card.approve, 'hidden', !card.unlock.hidden || finger);
  put(card.approve, 'disabled', over || !signKey || !stats || killed);
  put(card.unlock, 'disabled', over);
  put(card.deny, 'disabled', over);
  put(card.kill, 'disabled', over);
  put(card.more, 'disabled', Boolean(card.doneAt));
  if (card.kind) writeResult(card);
  else if (card.doneAt) showResult(card);
}

function renderCards(pending, history) {
  const waiting = new Set(pending.map(a => a.id));
  for (const a of pending) {
    if (!cards.has(a.id)) addCard(a);
    const card = cards.get(a.id);
    card.touch = a.touchId;
    if (!card.doneAt) continue;
    if (!card.settled) {
      // Its proxy was just slow to answer.
      card.doneAt = 0;
      card.kind = '';
    }
  }
  const now = performance.now();
  const leaving = [];
  for (const [id, card] of cards) {
    const settled = history.find(a => a.id === id);
    // A proxy that hangs still holds its calls, so nothing is known to be over yet.
    const unknown = !settled && silent.includes(card.approval.serverId);
    if (!waiting.has(id) && !card.doneAt && !card.busy && !unknown) finish(card, settled);
    if (!waiting.has(id) && card.kind && now - card.doneAt > SHOW_MS[card.kind]) leaving.push(card);
    else renderCard(card);
  }
  if (leaving.length) land(leaving);
  put($('no-pending'), 'hidden', cards.size > 0);
  renderEmpty();
  put($('waiting'), 'textContent', !pending.length ? 'Nothing waiting' : pending.length + (pending.length === 1 ? ' call' : ' calls') + ' waiting for you');
}

const EASE_OUT = 'cubic-bezier(0.23, 1, 0.32, 1)';
const EASE_MOVE = 'cubic-bezier(0.77, 0, 0.175, 1)';
const LAND_MS = 380;

/** For people who asked their computer for less motion, things only fade. */
const calm = () => matchMedia('(prefers-reduced-motion: reduce)').matches;

function play(node, frames, ms, easing = EASE_OUT, delay = 0) {
  return node.animate(frames, { duration: ms, delay, easing, fill: 'backwards' });
}

const MARKS = {
  approved: 'm12 29 11 11 21-24', denied: 'M14 28h28', killed: 'M17 17h22v22H17z', timed_out: 'M28 14v15l9 6', gone: 'M14 28h28',
};

function markNode(kind) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', '0 0 56 56');
  svg.setAttribute('aria-hidden', 'true');
  svg.innerHTML = '<g fill="none" stroke="currentColor" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"><circle cx="28" cy="28" r="25" opacity="0.35" /><path pathLength="1" d="' + MARKS[kind] + '" /></g>';
  return svg;
}

/** Seen from the corner of an eye, once. Then the card is still, so that it can be read. */
function enter({ node }) {
  if (calm()) return void play(node, [{ opacity: 0 }, { opacity: 1 }], 180, 'ease');
  play(node, [{ opacity: 0, transform: 'translateY(14px) scale(0.985)' }, { opacity: 1, transform: 'none' }], 280);
  const ring = (alpha, width) => ({ outline: '2px solid rgb(252 115 77 / ' + alpha + ')', outlineOffset: width + 'px' });
  for (const delay of [220, 900]) play(node, [ring(0.9, 0), ring(0, 14)], 620, EASE_OUT, delay);
}

/**
 * The proxy checks once more after an approval, and only then writes that the call was allowed. What the server
 * did with it isn't known, so the page doesn't say that it ran.
 */
function letThrough({ approval: a }) {
  const decided = latestAudit.find(e => e.event === 'APPROVAL_DECIDED' && e.details.approvalId === a.id);
  return Boolean(decided) && latestAudit.some(e => e.event === 'TOOL_ALLOWED' && e.seq > decided.seq
    && e.agentId === a.agentId && e.details.serverId === a.serverId && e.details.toolName === a.toolName);
}

/** The title and up to two sentences. */
function resultWords(card) {
  const a = card.approval;
  const { status, decidedBy } = card.settled || {};
  const by = person(decidedBy);
  const who = !decidedBy || by === 'You' ? '' : ' by ' + by;
  const target = helpOf(a) && typeof a.help.target === 'string' && a.help.target || 'The ' + a.toolName + ' call';
  if (decidedBy === 'system:client-gone') return ['The app stopped waiting', card.stopped];
  if (decidedBy === 'system:proxy-stopped') return ['Haltwing was closed', card.stopped];
  switch (status) {
    case 'approved':
      return ['Approved' + who, letThrough(card) ? target + ' was let through to ' + a.serverId + '.' : 'It counts for this one call only.', 'The next call like this one will wait for you again.'];
    case 'denied': return ['Denied' + who, card.stopped];
    case 'killed': return ['All agents stopped', card.stopped, 'They stay stopped until you reset the kill switch.'];
    case 'timed_out': return ['Nobody answered', 'So it was refused. ' + card.stopped];
  }
  return [GONE];
}

function writeResult(card) {
  const words = resultWords(card);
  card.words.forEach((node, i) => put(node, 'textContent', shown(words[i] || '')));
}

/** The card turns into its result. Each ending has a move of its own. */
function showResult(card) {
  const { panel, gate, words } = card;
  const { status, decidedBy } = card.settled || {};
  const kind = card.kind = SHOW_MS[status] && !/^system:(client-gone|proxy-stopped)$/.test(decidedBy) ? status : 'gone';
  const mark = markNode(kind);
  card.mark.replaceWith(mark);
  card.mark = mark;
  writeResult(card);
  put(card.node, 'className', cardClass(card));
  const box = card.node.getBoundingClientRect();
  if (!box.width) return;
  // In the middle of what can be seen of a card that is higher than the screen.
  const above = Math.max(0, document.querySelector('header').getBoundingClientRect().bottom - box.top);
  const below = Math.max(0, box.bottom - innerHeight);
  if (box.height - above - below > 220) {
    panel.style.paddingTop = 24 + above + 'px';
    panel.style.paddingBottom = 24 + below + 'px';
  }
  if (calm()) {
    for (const node of [panel, gate]) play(node, [{ opacity: 0 }, { opacity: 1 }], 160, 'ease');
    return;
  }
  let wait = 90;
  if (kind === 'denied') {
    const [up, down] = gate.children;
    play(up, [{ transform: 'translateY(-101%)' }, { transform: 'none' }], 240);
    play(down, [{ transform: 'translateY(101%)' }, { transform: 'none' }], 240);
    play(mark, [{ opacity: 0 }, { opacity: 1 }], 160, 'ease', 150);
    wait = 150;
  } else if (kind === 'approved' || kind === 'killed') {
    const x = card.pressed ? card.pressed.x - box.left : box.width / 2;
    const y = card.pressed ? card.pressed.y - box.top : box.height / 2;
    const far = Math.ceil(Math.hypot(Math.max(x, box.width - x), Math.max(y, box.height - y)));
    const circle = (size) => ({ clipPath: 'circle(' + size + 'px at ' + x + 'px ' + y + 'px)' });
    play(panel, [circle(0), circle(far)], kind === 'killed' ? 220 : 320);
    const line = mark.querySelector('path');
    line.setAttribute('stroke-dasharray', '1');
    play(line, [{ strokeDashoffset: 1 }, { strokeDashoffset: 0 }], 260, EASE_OUT, 120);
  } else {
    play(panel, [{ opacity: 0 }, { opacity: 1 }], 280, 'ease');
  }
  words.forEach((word, i) => play(word, [{ opacity: 0, transform: 'translateY(8px)' }, { opacity: 1, transform: 'none' }], 220, EASE_OUT, wait + i * 40));
}

/** Remembers where things are, and slides them from there after the page changed. A click always lands where they really are. */
function slide() {
  const nodes = [$('no-pending'), $('trail'), ...[...cards.values()].map(c => c.node)];
  const before = new Map(nodes.filter(n => n.offsetWidth).map(n => [n, n.getBoundingClientRect().top]));
  return () => {
    if (calm()) return;
    for (const [node, top] of before) {
      const by = node.isConnected && node.offsetWidth ? top - node.getBoundingClientRect().top : 0;
      if (Math.abs(by) > 1) play(node, [{ transform: 'translateY(' + by + 'px)' }, { transform: 'none' }], LAND_MS, EASE_MOVE);
    }
  };
}

/** Results that were up long enough leave the list, and each lands as its own row in the audit trail. */
function land(leaving) {
  const slideRest = slide();
  const oldRows = [...rows.values()];
  const from = leaving.map(card => card.node.getBoundingClientRect());
  for (const card of leaving) {
    if (card.kind === 'timed_out') missed.push(card.stopped);
    const list = [...cards.values()];
    const next = list.slice(list.indexOf(card) + 1).some(c => !c.kind);
    cards.delete(card.approval.id);
    // The next card moves up at once, but a strip stays in between, so that none of its buttons gets under the pointer.
    if (next && pointerOnCards) card.node.replaceWith(el('div', 'left', 'Moved to the audit trail'));
    else card.node.remove();
    for (const button of [card.unlock, card.finger, card.approve, card.deny, card.kill, card.more]) movedAt.delete(button);
  }
  later.push(() => {
    fitStrips();
    const trips = leaving.map((card, i) => {
      const entry = latestAudit.find(e => e.event === 'APPROVAL_DECIDED' && e.details.approvalId === card.approval.id);
      const row = entry && rows.get(entry.hash);
      // Measured where it will be, before anything starts to slide.
      return row && { card, row, from: from[i], to: row.getBoundingClientRect() };
    }).filter(Boolean);
    slideRest();
    const still = calm() || document.hidden;
    for (const trip of trips) {
      const glow = () => play(trip.row, [{ backgroundColor: 'rgb(255 255 255 / 0.14)' }, { backgroundColor: 'transparent' }], 1200, 'ease');
      if (still || !trip.from.width) glow();
      else fly(trip).then(glow);
    }
    if (still) return;
    // The rows that were there make room.
    const added = [...rows.values()].filter(row => !oldRows.includes(row));
    const height = added.reduce((sum, row) => sum + row.offsetHeight, 0);
    for (const row of oldRows) if (row.isConnected && height) play(row, [{ transform: 'translateY(' + -height + 'px)' }, { transform: 'none' }], LAND_MS, EASE_MOVE);
    for (const row of added) if (!trips.some(trip => trip.row === row)) play(row, [{ opacity: 0 }, { opacity: 1 }], 200, 'ease', LAND_MS - 60);
  });
}

/**
 * The card folds down to its lower edge until it is as high as a row, and goes along with the trail to its place there.
 * It gets smaller by being cut, so nothing in it is squeezed, and it is one thing from start to end.
 */
function fly({ card, row, from, to }) {
  const box = el('div', 'flyer ' + cardKind(card), '');
  const picture = card.panel.cloneNode(true);
  const copy = row.cloneNode(true);
  // Only a picture of them. The real ones have been read out, and are there to be used.
  box.inert = true;
  picture.removeAttribute('role');
  copy.removeAttribute('open');
  const width = Math.max(from.width, to.width);
  Object.assign(box.style, { left: from.left + 'px', top: from.top + 'px', width: width + 'px', height: from.height + 'px' });
  Object.assign(picture.style, { width: from.width + 'px', opacity: 0 });
  Object.assign(copy.style, { width: to.width + 'px', height: to.height + 'px' });
  box.append(picture, copy);
  document.body.append(box);
  row.style.visibility = 'hidden';
  // Off the screen is far enough, however long the page is.
  const down = Math.min(to.bottom, Math.max(from.bottom, innerHeight + 60)) - from.bottom;
  play(picture, [{ opacity: 1 }, { opacity: 0 }], 150, 'ease');
  play(copy, [{ opacity: 0 }, { opacity: 1 }], 180, 'ease', 130);
  box.animate([
    { clipPath: 'inset(0 ' + (width - from.width) + 'px 0 0 round 18px)' },
    { clipPath: 'inset(' + (from.height - to.height) + 'px ' + (width - to.width) + 'px 0 0 round 10px)' },
  ], { duration: 300, easing: EASE_MOVE, fill: 'forwards' });
  const trip = box.animate([{ transform: 'none' }, { transform: 'translate(' + (to.left - from.left) + 'px,' + down + 'px)' }],
    { duration: LAND_MS, easing: EASE_MOVE, fill: 'forwards' });
  return trip.finished.catch(() => {}).then(() => { row.style.visibility = ''; box.remove(); });
}

/** Makes a strip as low as it can be without any button lying under the pointer. */
function fitStrips() {
  const covers = () => [...$('pending').querySelectorAll('button')].some(button => {
    const box = button.getBoundingClientRect();
    return box.width && pointer.y > box.top - 12 && pointer.y < box.bottom + 12;
  });
  const strip = [...document.querySelectorAll('.left')].at(-1);
  if (!strip || !pointer) return;
  for (let height = 44; covers() && height < 200; height += 12) strip.style.height = height + 'px';
}

function closeGaps() {
  if (!document.querySelector('.left')) return;
  change(() => {
    later.push(slide());
    for (const strip of document.querySelectorAll('.left')) strip.remove();
  });
}

/** What is there when nothing waits. Calls that nobody answered stay until someone says that they saw it. */
function renderEmpty() {
  const text = stats.killed ? 'The kill switch is on, so every call is refused.' : 'Calls that match an approval rule will stop here until you decide.';
  const n = missed.length;
  if (emptyShows === n + text) return;
  emptyShows = n + text;
  const box = $('no-pending');
  box.textContent = n ? '' : text;
  if (!n) return;
  const seen = el('button', 'btn', 'Got it');
  seen.onclick = () => { missed = []; change(renderEmpty); };
  box.append(el('div', 'missed', '',
    el('b', '', 'You missed ' + n + (n === 1 ? ' call' : ' calls')),
    el('p', 'small muted', 'Nobody answered in time, so ' + (n === 1 ? 'it was' : 'they were') + ' refused. ' + (n === 1 ? missed[0] : 'The audit trail below shows which.')), seen));
}

function renderNote() {
  const text = message && performance.now() < messageUntil ? message
    : online ? '' : "Lost the connection to Haltwing. What you see below is out of date. Is the AI app still running?";
  put($('note'), 'textContent', text);
  put($('note'), 'hidden', !text);
}

/** Next to the waiting card, and louder while one waits. */
function renderLock() {
  const killed = Boolean(stats && stats.killed);
  put($('lockbox'), 'hidden', Boolean(signKey) || !stats);
  const finger = takesFinger();
  put($('lockbox'), 'className', 'panel lockbox' + (finger ? ' fine' : waiting.length || killed ? ' urgent' : ''));
  put($('lock'), 'hidden', !operator || finger);
  put($('lock'), 'className', 'lock' + (lockError ? ' wrong' : ''));
  put($('lock-command'), 'hidden', Boolean(operator) || finger);
  const minutes = chosenStay();
  put($('stay-row'), 'hidden', $('lock').hidden);
  put($('stay'), 'value', String(minutes));
  const [title, text] =
    finger ? ['Touch ID is on', 'When a call is held, a popup on this Mac shows it and asks for your finger, or for the password of your Mac if the lid is closed. You can also answer here.']
    : touch.on && !operator ? ['Approving needs a passcode now', touch.problem + ' You can still deny calls here. To approve without Touch ID, set a passcode in your own terminal and restart your AI apps:']
    : touch.on && !passcodeChanged ? ['Approving needs your passcode now', touch.problem]
    : !operator ? ['Set a passcode to approve calls', 'It proves an approval came from you and not from an agent. Until you have one, calls can only be denied. Run this in your own terminal:']
    : passcodeChanged ? ['The passcode was changed', 'This proxy still expects the old one. Quit and reopen your AI apps.']
    : killed ? ['Locked', 'Enter your passcode to reset the kill switch.']
    : waiting.length ? ["Locked, so you can't approve yet", 'Enter your passcode first. You can deny or kill without it.']
    : ['Locked', 'Unlock now, so you can approve as soon as a call comes in. You can deny calls and stop agents without it. It locks itself ' + (minutes ? 'after ' + (minutes === 60 ? '1 hour' : minutes + ' minutes') + ' without an approval.' : 'after each approval.')];
  put($('lock-title'), 'textContent', title);
  put($('lock-text'), 'textContent', text);
  put($('lock-error'), 'textContent', lockError);
  put($('lock-error'), 'hidden', !lockError);
}

/** What is known to have turned it on, in words. Anything else is shown as it is. */
function whyKilled(reason) {
  const call = /^Operator killed agent via Airlock approval \\S+ \\((.+)\\)$/.exec(reason);
  if (call) return 'Kill agent was pressed on a ' + call[1] + ' call.';
  return reason === 'Manual dashboard kill switch engaged' ? 'They were stopped on this page.'
    : reason === 'Manual CLI kill switch engaged' ? 'They were stopped with haltwing kill.' : reason;
}

function renderKill() {
  const killed = Boolean(stats && stats.killed);
  if (!killed || !signKey) confirming = false;
  const canReset = Boolean(signKey) || touch.on;
  put($('status-pill'), 'textContent', !online ? 'Not connected' : killed ? 'Stopped' : 'Armed');
  put($('status-pill'), 'className', 'pill' + (!online ? ' pill-lost' : killed ? ' pill-killed' : ''));
  // A cap that tripped here may have stopped only this one, and then the button still has something to do.
  put($('kill-btn'), 'hidden', killed && online && everyoneStopped);
  // The card says it first, and the banner takes over when the card leaves.
  put($('killed'), 'hidden', !killed || [...cards.values()].some(c => c.settled?.status === 'killed'));
  put($('kill-title'), 'textContent', everyoneStopped && !notStopped ? 'All agents are stopped' : 'The kill switch is on, so every call is refused');
  put($('kill-reason'), 'textContent', killed ? shown(whyKilled(stats.killReason || 'No reason was given.')) : '');
  put($('kill-left'), 'textContent', notStopped ? shown(notStopped) + ' Quit the apps that use them.' : '');
  put($('kill-left'), 'hidden', !notStopped);
  put($('reset-ask'), 'hidden', confirming);
  put($('reset-confirm'), 'hidden', !confirming);
  put($('reset-btn'), 'disabled', !canReset || resetting);
  put($('reset-btn'), 'textContent', resetting ? 'Answer the popup' : canReset ? 'Reset kill switch' : 'Unlock below to reset');
  put($('reset-how'), 'hidden', canReset);
}

const WINGS = '<path id="w" d="M0 2 10 10 13.5 21 2 13zM2 17 12.5 24 14 28H6z"/><use href="#w" transform="matrix(-1 0 0 1 32 0)"/>';
const svgIcon = (inside) => 'data:image/svg+xml,' + encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">' + inside + '</svg>');

/** For someone who is in another window: the tab says that a call waits, and for how long. */
function renderTab() {
  const killed = Boolean(stats && stats.killed);
  const next = waiting.map(timeLeft).filter(Boolean).sort((a, b) => a.length - b.length || (a < b ? -1 : 1))[0] || '';
  const n = online ? waiting.length : 0;
  const title = !online ? 'Not connected | Haltwing'
    : n ? (next + ' ' + (n === 1 ? 'Call' : n + ' calls') + ' waiting | Haltwing').trim()
    : killed ? 'Stopped | Haltwing' : 'Haltwing';
  if (document.title !== title) document.title = title;
  put($('icon'), 'href',
    n ? svgIcon('<circle cx="16" cy="16" r="16" fill="#fc734d"/><text x="16" y="23.5" font-family="system-ui,sans-serif" font-size="22" font-weight="800" text-anchor="middle" fill="#02070a">' + (n > 9 ? '9+' : n) + '</text>')
    : killed && online ? svgIcon('<circle cx="16" cy="16" r="16" fill="#d92d2a"/><rect x="9" y="9" width="14" height="14" rx="2" fill="#fff"/>')
    : svgIcon('<rect width="32" height="32" rx="7" fill="#02070a"/><g fill="' + (online ? '#fff' : '#8ca3b0') + '" transform="translate(4 4) scale(.75)">' + WINGS + '</g>'));
}

/** "$0.42". Less than a cent isn't nothing, so it says so. */
const money = (usd) => usd > 0 && usd < 0.01 ? 'under $0.01' : '$' + usd.toFixed(2);

function renderSpend(id, usd, max) {
  const ratio = max > 0 ? Math.min(1, usd / max) : 0;
  if ($('spend-' + id).title !== '$' + usd.toFixed(4)) {
    $('spend-' + id).title = '$' + usd.toFixed(4);
  }
  const text = money(usd) + ' of $' + max.toFixed(2);
  if ($('spend-' + id).textContent !== text) {
    $('spend-' + id).textContent = '';
    $('spend-' + id).append(el('b', '', money(usd)), el('span', 'small muted', ' of $' + max.toFixed(2)));
  }
  $('bar-' + id).style.width = ratio * 100 + '%';
  put($('bar-' + id), 'className', ratio >= 0.9 ? 'full' : ratio >= 0.7 ? 'most' : '');
}

/** "You", or "@ana in Slack". */
function person(by) {
  const chat = /^(slack|telegram):(.+)$/.exec(by);
  if (['operator:dashboard', 'operator:web', 'operator:touch-id', 'operator:mac-password', 'operator:pass'].includes(by)) return 'You';
  return chat ? chat[2] + ' in ' + (chat[1] === 'slack' ? 'Slack' : 'Telegram') : String(by || 'Someone');
}

const WHY_REFUSED = {
  KILLSWITCH_ACTIVE: 'the kill switch is on', LOOP_DETECTED: 'the same call again and again', SERVER_PAUSED: 'paused after errors',
  SPEND_HOURLY_EXCEEDED: 'hourly cap reached', SPEND_DAILY_EXCEEDED: 'daily cap reached',
};

/** What a line of the log means. The code behind it, and everything else, is one click away. */
function meaning(e) {
  const d = e.details || {};
  const why = Object.hasOwn(WHY_REFUSED, String(d.code)) ? ', ' + WHY_REFUSED[d.code] : '';
  switch (e.event) {
    case 'SCHEMA_PINNED': return 'Tools checked and remembered';
    case 'SCHEMA_RUGPULL_BLOCKED':
      return d.violations ? 'Blocked, its tools changed'
        : /^Tool not present/.test(d.reason) ? "Blocked, it isn't a known tool"
        : /^The login server/.test(d.reason) ? 'Blocked, the login server changed' : 'Blocked, its tools are not trusted';
    case 'TOOL_ALLOWED': return d.notAsked ? 'Allowed without asking, because ' + (/same people/.test(d.notAsked) ? 'you approved a message to the same people' : 'you turned off asking for 1 hour') : 'Allowed';
    case 'TOOL_DENIED': return d.ruleId ? 'Blocked by a rule' : "Blocked, it couldn't be checked";
    case 'APPROVAL_REQUESTED': return 'Held';
    case 'APPROVAL_DECIDED':
      return d.decision === 'timed_out' ? 'Blocked, nobody answered'
        : d.decidedBy === 'system:client-gone' ? 'Blocked, the app stopped waiting'
        : d.decidedBy === 'system:proxy-stopped' ? 'Blocked, Haltwing was closed'
        : d.decision === 'approved' ? person(d.decidedBy) + ' approved it' + (d.decidedBy === 'operator:touch-id' ? ' with Touch ID' : d.decidedBy === 'operator:mac-password' ? ' with the password of your Mac' : d.decidedBy === 'operator:pass' ? ', with 1 hour without asking' : '')
        : d.decision === 'denied' ? person(d.decidedBy) + ' denied it'
        : d.decision === 'killed' ? person(d.decidedBy) + ' killed the agent' : 'Decided';
    case 'CIRCUIT_TRIPPED': return 'Blocked' + why;
    case 'KILLSWITCH_ENGAGED': return 'All agents were stopped';
    case 'KILLSWITCH_RESET': return 'You reset the kill switch';
    case 'ASKING_PAUSED': return 'You turned off asking for 1 hour';
    case 'ASKING_RESUMED': return 'Asking is on again';
    case 'LLM_REQUEST_ALLOWED': return d.upstreamStatus ? 'Model request failed (' + d.upstreamStatus + ')' : 'Model request allowed';
    case 'LLM_REQUEST_BLOCKED': return 'Model request blocked' + why;
  }
  return String(e.event);
}

const clockTime = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' });
const dayAndTime = new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });

/** Local time, with the day if it wasn't today. */
function when(timestamp) {
  const at = new Date(timestamp);
  if (Number.isNaN(at.getTime())) return String(timestamp);
  return (at.toDateString() === new Date().toDateString() ? clockTime : dayAndTime).format(at);
}

function logRow(e) {
  const d = e.details || {};
  const about = [d.toolName, d.model, d.toolCount && d.toolCount + (d.toolCount === 1 ? ' tool' : ' tools'), d.serverId, typeof d.costUsd === 'number' && money(d.costUsd)].filter(Boolean).join(' · ');
  const fact = (label, value) => [el('dt', '', label), el('dd', '', String(value))];
  const arrow = $('arrow').cloneNode(true);
  arrow.removeAttribute('id');
  return el('details', 'log-row', '',
    el('summary', '', '',
      el('time', '', when(e.timestamp)), el('span', 'dec dec-' + e.decision, meaning(e)),
      el('span', 'subject code muted', about), el('span', 'agent muted', e.agentId), arrow),
    el('div', 'entry code', '',
      el('pre', '', JSON.stringify(e.details, null, 2)),
      el('dl', '', '',
        ...fact('event', e.event + ', ' + e.decision), ...fact('time', e.timestamp), ...fact('entry', e.seq + ' in workspace ' + e.workspace + ', by ' + e.agentId),
        ...fact('previous hash', e.prevHash), ...fact('hash', e.hash))));
}

const rows = new Map();
/** Only adds what is new, so an entry you opened stays open. */
function renderAudit(audit) {
  const now = new Set(audit.map(e => e.hash));
  for (const [hash, row] of rows) {
    if (now.has(hash)) continue;
    row.remove();
    rows.delete(hash);
  }
  // What became of a card is written down here when the card gets here.
  const until = Math.min(...audit.filter(e => e.event === 'APPROVAL_DECIDED' && cards.get(e.details.approvalId)?.kind).map(e => e.seq));
  for (const e of [...audit].reverse()) {
    if (rows.has(e.hash) || e.seq >= until) continue;
    const row = logRow(e);
    rows.set(e.hash, row);
    $('audit').prepend(row);
  }
  put($('log-about'), 'textContent', !audit.length
    ? 'Every decision gets logged here. Nothing yet.'
    : 'The latest ' + audit.length + (audit.length === 1 ? ' entry' : ' entries') + '. Each one is chained to the one before it by its hash.');
}

function render(data) {
  if (stats && stats.killReason !== data.stats.killReason) confirming = false;
  stats = data.stats;
  operator = data.operator;
  passcodeChanged = Boolean(data.passcodeChanged);
  touch = { on: Boolean(data.touchId?.on), problem: data.touchId?.problem || '' };
  silent = data.silent || [];
  everyoneStopped = Boolean(data.everyoneStopped);
  notStopped = data.notStopped || '';
  // Unlocked for a passcode that this proxy doesn't take.
  if (signKey && operator?.publicKey !== signKeyFor) signKey = null;
  waiting = data.pending;
  latestAudit = data.audit;
  put($('relock'), 'hidden', !signKey);
  renderNote();
  renderSpend('hr', stats.spendHourUsd, stats.maxSpendHourUsd);
  renderSpend('day', stats.spendDayUsd, stats.maxSpendDayUsd);
  put($('cnt-allow'), 'textContent', String(stats.totalAllowed));
  put($('cnt-block'), 'textContent', String(stats.totalBlocked));
  put($('cnt-block'), 'className', stats.totalBlocked ? 'sev-critical' : '');
  put($('cnt-error'), 'textContent', String(stats.recentErrorCount));
  put($('cnt-error'), 'className', stats.recentErrorCount ? 'sev-high' : '');
  renderTeam(data.team || []);
  renderPasses(data.passes || []);
  renderCards(data.pending, data.history);
  renderKill();
  renderLock();
  renderAudit(data.audit);
}

/** Says which servers don't ask for now, because a person said so in the popup. */
function renderPasses(passes) {
  const time = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit' });
  put($('passes-text'), 'textContent', passes.map(p => shown(p.serverId) + " doesn't ask until " + time.format(new Date(p.until)) + '.').join(' '));
  put($('passes'), 'hidden', !passes.length);
}

/** Says for which projects a team file adds rules. */
function renderTeam(team) {
  const lines = team.map(t => t.broken
    ? 'The team file of ' + shown(t.project) + " can't be used, so every call there is refused. Run npx haltwing team check in that folder."
    : 'Team rules on for ' + shown(t.project) + ': ' + t.rules + (t.rules === 1 ? ' rule.' : ' rules.'));
  put($('team'), 'textContent', lines.join(' '));
  put($('team'), 'hidden', !lines.length);
}

async function refresh() {
  if (isOver()) signKey = null;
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
      for (const card of cards.values()) renderCard(card);
    }
    renderTab();
  });
}

async function poll() {
  if (polling) return;
  polling = true;
  try {
    await refresh();
  } finally {
    polling = false;
  }
}

// Browsers may slow down the timers of a page in the background. A worker's timer keeps its pace.
function keepPolling() {
  const again = () => poll().then(() => setTimeout(again, 500));
  try {
    const ticker = new Worker(URL.createObjectURL(new Blob(['setInterval(() => postMessage(0), 500)'])));
    ticker.onmessage = poll;
    ticker.onerror = again;
  } catch {
    again();
  }
}

$('lock').onsubmit = unlock;
$('relock').onclick = lock;
$('stay').onchange = (event) => chooseStay(event.target.value);
$('kill-btn').onclick = engage;
$('ask-again').onclick = async () => { await post('/api/asking/resume', {}, 'It still does not ask.'); refresh(); };
// The popup asks if you are sure, so this doesn't.
$('reset-btn').onclick = () => signKey ? askReset(true) : reset();
$('reset-no').onclick = () => askReset(false);
$('reset-yes').onclick = reset;
$('pending').onpointerenter = () => { pointerOnCards = true; };
$('pending').onpointerleave = () => {
  pointerOnCards = false;
  closeGaps();
};
keepPolling();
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
const NO_TOUCH_ID = "Touch ID isn't on here. To turn it on, run: npx haltwing setup";
const NOT_FOUND = "Approval not found or already resolved";
const NO_ANSWER = "The proxy that may hold this call isn't answering, so nothing was approved. Try again when it does.";

/** Whoever approved this through another proxy was told by now that it failed, so it must not go through any more. */
function refuseIfLate(req: http.IncomingMessage): void {
  const deadline = req.headers[DEADLINE_HEADER];
  if (deadline !== undefined && !(Date.now() < Number(deadline))) throw new HttpError(409, NO_ANSWER);
}

/** Whatever a person didn't agree to is refused, with the reason in words. */
const orRefuse = <T>(asked: Promise<T>): Promise<T> =>
  asked.catch((err: unknown) => {
    throw new HttpError(409, err instanceof Error ? err.message : String(err));
  });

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

/** Which project's team rules a proxy adds. Shown so that people can see that they are on. */
interface TeamShown {
  project: string;
  rules: number;
  broken: boolean;
}

const isPass = (v: unknown): v is { serverId: string; until: number } =>
  typeof v === "object" && v !== null && typeof (v as { serverId?: unknown }).serverId === "string" && Number.isFinite((v as { until?: unknown }).until);

const isTeamShown = (v: unknown): v is TeamShown => {
  const team = v as Partial<TeamShown> | null;
  return typeof team === "object" && team !== null && typeof team.project === "string" && typeof team.rules === "number" && typeof team.broken === "boolean";
};

interface PeerState {
  team?: unknown;
  passes?: unknown;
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
  team?: Team | null;
}): Promise<AirlockServerHandle> {
  const { port, airlock, circuit, audit, operator, peers, slackSigningSecret } = options;
  const { touchId } = airlock;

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

  const afterReset = () => {
    const cap = orElse(null, () => usedUpCap(circuit.limits, audit));
    return cap ? `The kill switch is off, but ${cap}` : "";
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
      if (!fromPeer) touchId.check();
      const until = airlock.trust.passUntil();
      const passes = until !== null && options.serverId ? [{ serverId: options.serverId, until }] : [];
      const own = options.team;
      const team: TeamShown[] = own ? [{ project: own.project, rules: own.rules.count, broken: own.problem !== undefined }] : [];
      if (!fromPeer && peers) {
        for (const { peer: { serverId }, status, body } of await peers.ask("/api/state")) {
          const peer = body as PeerState | null;
          if (status === NO_REPLY) silentServers.push(serverId);
          if (status !== 200 || !areApprovals(peer?.pending) || !areApprovals(peer.history)) continue;
          pending = pending.concat(peer.pending);
          history = history.concat(peer.history);
          if (Array.isArray(peer.passes)) passes.push(...peer.passes.filter(isPass));
          if (Array.isArray(peer.team)) team.push(...peer.team.filter(isTeamShown));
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
        touchId: { on: touchId.on, problem: touchId.on ? touchId.problem : null },
        passes: passes.slice(0, 64),
        everyoneStopped: fs.existsSync(userKillFile()), notStopped: killProblem(),
        team: [...new Map(team.map(({ project, rules, broken }) => [JSON.stringify([project, rules, broken]), { project, rules, broken }])).values()].slice(0, 20),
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
      // Only a finger is written down as one.
      const decidedBy = typeof body.decidedBy === "string" && !/touch-id|mac-password|operator:pass/i.test(body.decidedBy) ? body.decidedBy : "operator:dashboard";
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

    // Makes every server ask again. It only ever makes Haltwing stricter, so it needs no signature.
    if (req.method === "POST" && url.pathname === "/api/asking/resume") {
      await readJsonBody(req);
      if (airlock.trust.endPass()) audit.tryLog("ASKING_RESUMED", "ALLOW", { serverId: options.serverId });
      if (!fromPeer) await peers?.ask(url.pathname, { method: "POST", body: "{}" });
      return sendJson(res, 200, { ok: true });
    }

    // Only opens the popup. What it answers settles the call, and shows up in the state.
    const askMatch = url.pathname.match(/^\/api\/approvals\/([^/]+)\/touch-id$/);
    if (req.method === "POST" && askMatch) {
      await readJsonBody(req);
      if (!touchId.on) throw new HttpError(403, NO_TOUCH_ID);
      const id = decodeId(askMatch[1]);
      if (circuit.isKillSwitchEngaged()) throw new HttpError(409, KILLED_MESSAGE);
      if (airlock.askTouchId(id)) return sendJson(res, 202, { id });
      const replies = fromPeer ? [] : ((await peers?.ask(url.pathname, { method: "POST", body: "{}" }, 2500)) ?? []);
      const owner = replies.find((r) => r.status !== 404 && r.status !== NO_REPLY);
      return sendJson(res, owner?.status ?? 404, owner?.body ?? { error: NOT_FOUND });
    }

    // For another proxy, or `haltwing reset`. It resets nothing here: the answer is what the others believe.
    if (req.method === "POST" && url.pathname === "/api/touch-id/reset") {
      await readJsonBody(req);
      if (!touchId.on) throw new HttpError(403, NO_TOUCH_ID);
      return sendJson(res, 200, await orRefuse(askForReset(touchId)));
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
      const body = (await readJsonBody(req)) as { clearedAt?: string; signature?: string; touchId?: boolean };
      if (body.touchId === true) {
        if (!touchId.on) throw new HttpError(403, NO_TOUCH_ID);
        if (!circuit.isKillSwitchEngaged()) throw new HttpError(409, "The kill switch isn't on.");
        const clearance = await orRefuse(resetByPerson(touchId));
        if (!circuit.resetKillSwitch(clearance)) throw new HttpError(409, "Something was stopped again meanwhile, so the kill switch is still on. Try again.");
        audit.tryLog("KILLSWITCH_RESET", "ALLOW", { clearedAt: clearance.clearedAt, by: BY_PERSON });
        return sendJson(res, 200, { ok: true, stats: currentStats(), next: afterReset() });
      }
      const { clearedAt, signature } = body;
      // Dated ahead, it would also clear kills that haven't happened yet.
      const dated = typeof clearedAt === "string" && Date.parse(clearedAt) < Date.now() + 5000;
      // Only a kill of the whole user reached these.
      const elsewhere = fs.existsSync(userKillFile()) ? proxiesElsewhere(operator.file) : [];
      const others = proxiesWithOtherPasscode(operator);
      if (others.length > 0) throw new HttpError(409, stillOtherPasscode(others));
      requireOperator(() => dated && circuit.resetKillSwitch({ clearedAt, signature }));
      audit.tryLog("KILLSWITCH_RESET", "ALLOW", { clearedAt });
      const next = [
        afterReset(),
        ...(elsewhere.length > 0 ? [`Still stopped, because of another passcode: ${elsewhere.map((r) => r.serverId).join(", ")}. Reset them in their own console.`] : []),
      ];
      return sendJson(res, 200, { ok: true, stats: currentStats(), next: next.filter(Boolean).join(" ") });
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
  noteUrl(airlockUrl);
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
