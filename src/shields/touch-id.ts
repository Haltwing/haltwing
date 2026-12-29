import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import type { PendingApproval } from "../types.js";
import { withFileLock } from "../util/file-lock.js";
import { isRunning } from "../util/process.js";
import { haltwingHome } from "./operator.js";
import { showHidden } from "./policy.js";
import { appBinary, appFingerprint, touchIdApp, touchIdFolder } from "./touch-id-app.js";

const MAX_CALL = 140;
const MAX_NAME = 40;
/** People touch by reflex. So after this many popups in a minute, of all proxies together, calls wait in the dashboard. */
export const POPUPS_A_MINUTE = 3;
/** The ones that someone asks for in the dashboard or a terminal count too, but only stop here. */
const ASKED_A_MINUTE = 10;
/** A second touch that was meant for one popup must not answer the next. */
const PAUSE_MS = 1000;
const LOOK_MS = 250;
/** How long someone has to say that a reset, or a first passcode, comes from them. */
const PERSON_MS = 60_000;

// ---- What the popup says

/** On one line, and without the quotes that Haltwing puts around it, so it can't seem to end early. */
const oneLine = (text: string) => showHidden(text.replace(/\s+/g, " ").trim()).replace(/[“”„‟«»]/g, '"');

/** Someone else chose these names. One that could read like a sentence is put in quotes. */
function nameText(name: string): string {
  const line = oneLine(name);
  const short = line.length > MAX_NAME ? `${line.slice(0, MAX_NAME)}…` : line;
  return /^[\w.@:/-]+…?$/.test(short) ? short : `“${short}”`;
}

/** The value itself if the call has just one, because `{"sql": "…"}` is harder to read. Empty if there is nothing in it. */
function callText(args: string): string {
  try {
    const values = Object.values(JSON.parse(args) as object);
    if (values.length === 0) return "";
    if (values.length === 1 && typeof values[0] === "string") return values[0];
  } catch {
    // Not JSON, so it is shown as it is.
  }
  return args;
}

/** Whether the popup shows every word of the call. */
const showsAll = (wholeCall: string) => oneLine(callText(wholeCall)).length <= MAX_CALL;

/**
 * macOS puts "Haltwing is trying to" in front, and a full stop after it. What the agent wrote is between curly quotes, on a
 * line of its own, and always starts at the start.
 */
export function popupText(a: Pick<PendingApproval, "agentId" | "serverId" | "toolName" | "help">, wholeCall: string): string {
  const call = oneLine(callText(wholeCall));
  const shown = call.length > MAX_CALL ? `“${call.slice(0, MAX_CALL)}…” and more. Look at the whole call first` : call && `“${call}”`;
  const help = a.help && [a.help.does, a.help.more && "That isn't all of it.", a.help.undo.replace(/^No\. /, "")].filter(Boolean).join(" ");
  return [`let ${nameText(a.agentId)} use ${nameText(a.toolName)} on ${nameText(a.serverId)}${shown && ":"}`, shown, help].filter(Boolean).join("\n\n").replace(/\.$/, "");
}

// ---- One popup at a time, of all proxies of this user

interface Turns {
  open?: { pid: number; id: string; until: number };
  /** No popup before this. */
  notBefore?: number;
  /** When the latest ones opened. */
  opened: number[];
}

const turnsFile = () => path.join(touchIdFolder(), "turns.json");

function readTurns(now: number): Turns {
  let turns: Turns = { opened: [] };
  try {
    turns = JSON.parse(fs.readFileSync(turnsFile(), "utf8")) as Turns;
  } catch {
    // The first one, or half written. There is a popup too many at worst.
  }
  const { open, notBefore = 0 } = turns;
  return {
    // Whoever had it may have crashed. A date far ahead means that the clock was set back.
    ...(open && isRunning(open.pid) && open.until > now && open.until < now + 2 ** 31 && { open }),
    ...(notBefore > now && notBefore <= now + PAUSE_MS && { notBefore }),
    opened: Array.isArray(turns.opened) ? turns.opened.filter((at) => at > now - 60_000 && at <= now) : [],
  };
}

const writeTurns = (turns: Turns) => fs.writeFileSync(turnsFile(), JSON.stringify(turns), { mode: 0o600 });

function takeTurn(id: string, ms: number, most: number): "go" | "wait" | "enough" {
  const full = (turns: Turns) => (turns.opened.length >= most ? "enough" : turns.open || turns.notBefore ? "wait" : null);
  const before = full(readTurns(Date.now()));
  if (before) return before;
  return withFileLock(turnsFile(), () => {
    const now = Date.now();
    const turns = readTurns(now);
    const not = full(turns);
    if (not) return not;
    writeTurns({ open: { pid: process.pid, id, until: now + ms + 10_000 }, opened: [...turns.opened, now] });
    return "go";
  });
}

function endTurn(id: string, shown: boolean): void {
  try {
    withFileLock(turnsFile(), () => {
      const now = Date.now();
      const { open, opened } = readTurns(now);
      if (open && (open.pid !== process.pid || open.id !== id)) return;
      writeTurns({ notBefore: shown ? now + PAUSE_MS : 0, opened: shown ? opened : opened.slice(0, -1) });
    });
  } catch {
    // It runs out by itself.
  }
}

// ---- The popup

type Answer = "approved" | "denied" | "open" | "closed" | "unavailable";
const ANSWERS: string[] = ["approved", "denied", "open", "closed", "unavailable"] satisfies Answer[];

interface Question {
  reason: string;
  /** The button that says no. */
  no: string;
  /** Another button, that answers "open". */
  other?: string;
  /** Also takes the password of this Mac, for when there is no finger to be had. */
  passwordToo?: boolean;
  ms: number;
}

const LOCKED_OUT = -8;
const WHY_NOT = "Touch ID can't be used right now. Is the lid closed, or are you connected from elsewhere?";
const whyNot = (code?: number) => (code === LOCKED_OUT ? "Touch ID is locked after too many tries. Lock this Mac and unlock it with your password." : WHY_NOT);

/** Runs the app. Only what it says itself counts, and only in full. Everything else is "closed", which decides nothing. */
function runApp(app: string, env: Record<string, string>, ms: number): { child: ChildProcess; answer: Promise<{ answer: string; code?: number }> } {
  const child = spawn(appBinary(app), [], { stdio: ["ignore", "pipe", "ignore"], env: { HOME: process.env.HOME ?? "", ...env } });
  const answer = new Promise<{ answer: string; code?: number }>((resolve) => {
    let out = "";
    const timer = setTimeout(() => child.kill("SIGKILL"), ms);
    const done = (started: boolean) => {
      clearTimeout(timer);
      try {
        const { answer, code } = JSON.parse(out) as { answer: unknown; code?: number };
        if (child.exitCode === 0 && typeof answer === "string") return resolve({ answer, code });
      } catch {
        // It was closed or crashed, so nobody answered.
      }
      resolve({ answer: started ? "closed" : "unavailable" });
    };
    child.stdout!.on("data", (d: Buffer) => { if (out.length < 1000) out += d.toString(); });
    child.on("error", () => done(false));
    child.on("close", () => done(true));
  });
  return { child, answer };
}

interface Waiting {
  approval: PendingApproval;
  reason: string;
  /** Someone pressed the button for it in the dashboard. */
  asked: boolean;
  /** Instead of the way to the dashboard, the popup has a button to stop asking. */
  offerPass: boolean;
  /** There is no finger to be had, so it asks for the password of this Mac. */
  passwordToo: boolean;
}

/** What a person agrees to when they turn off asking. macOS puts "Haltwing is trying to" in front. */
export const passText = ({ agentId, serverId }: Pick<PendingApproval, "agentId" | "serverId">) =>
  `stop asking about ${nameText(serverId)} for 1 hour.\n\nWhatever ${nameText(agentId)} does there in that time goes through, also deleting things. ` +
  "Money still asks, and what Haltwing always blocks stays blocked"

/**
 * Asks for a finger in front of whatever the person is doing. A call is only approved if macOS says that the finger
 * matched, or the password of this Mac when there is no finger to be had. Anything else but Deny leaves it held, for the dashboard, Slack or Telegram.
 */
export class TouchId {
  private readonly queue: Waiting[] = [];
  private current?: { id: string; child?: ChildProcess };
  /** The call whose popup is being replaced by the question whether to stop asking. */
  private offering?: string;
  private timer?: NodeJS.Timeout;
  /**
   * What the app was when this process started. Like the passcode it is fixed from then on, so that an app
   * that someone puts there later doesn't get to approve anything before the next start.
   */
  private readonly pinned: string | null;
  private checkedAt = -Infinity;
  private closed = false;
  /** Why no popup can be shown, in words. */
  public problem: string | null = null;
  /** Set by the Airlock that holds the calls. */
  public onDecision: (id: string, decision: "approved" | "denied", how: "touch-id" | "mac-password") => void = () => {};
  public onPass: () => void = () => {};
  public pageUrl: () => string = () => "";
  public isKilled: () => boolean = () => false;

  constructor(
    enabled: boolean,
    private readonly log: (msg: string) => void = () => {},
    private readonly openPage = (url: string) => void spawn("/usr/bin/open", [url], { stdio: "ignore" }).on("error", () => {}),
  ) {
    this.pinned = enabled ? appFingerprint(touchIdApp()) : null;
  }

  /** Whether `setup` had turned it on when this process started, and no setting turned it off. */
  public get wasOn(): boolean {
    return this.pinned !== null;
  }

  /** The same, unless it was taken out since. The lid may still be closed. */
  public get on(): boolean {
    return this.wasOn && fs.existsSync(appBinary(touchIdApp()));
  }

  private trouble(problem: string | null): void {
    if (problem && problem !== this.problem) this.log(`${problem} Held calls wait in the dashboard`);
    this.problem = problem;
  }

  /** Finds out, without showing anything, whether a popup could be shown. Not more often than needed. */
  public check(): void {
    if (!this.on || this.current || performance.now() - this.checkedAt < 15_000) return;
    this.checkedAt = performance.now();
    if (!this.unchanged()) return;
    const available = async (env: Record<string, string>) => (await runApp(touchIdApp(), { HW_CHECK: "1", ...env }, 10_000).answer);
    void (async () => {
      const finger = await available({});
      const ok = finger.answer === "available" || (await available({ HW_PASSWORD_TOO: "1" })).answer === "available";
      this.trouble(ok ? null : whyNot(finger.code));
    })();
  }

  private unchanged(): boolean {
    if (appFingerprint(touchIdApp()) === this.pinned) return true;
    this.trouble("The Touch ID popup isn't the one this was started with, so it isn't used. Quit and reopen your AI apps.");
    return false;
  }

  /** Shows one popup if it is its turn. Null if it isn't. */
  private show(id: string, { reason, no, other, passwordToo, ms }: Question, most: number): "wait" | "enough" | Promise<{ answer: Answer; code?: number }> {
    if (!this.unchanged()) return Promise.resolve({ answer: "unavailable" });
    let turn: ReturnType<typeof takeTurn>;
    try {
      turn = takeTurn(id, ms, most);
    } catch (err) {
      this.trouble(`Touch ID can't be used: ${err instanceof Error ? err.message : String(err)}.`);
      return Promise.resolve({ answer: "unavailable" });
    }
    if (turn !== "go") return turn;
    const env = {
      HW_REASON: reason, HW_NO: no, HW_MS: String(ms), HW_PARENT: String(process.pid),
      ...(other && { HW_OTHER: other }), ...(passwordToo && { HW_PASSWORD_TOO: "1" }),
    };
    const { child, answer } = runApp(touchIdApp(), env, ms + 5000);
    this.current = { id, child };
    return answer.then((said) => {
      this.current = undefined;
      const result = { ...said, answer: (ANSWERS.includes(said.answer) ? said.answer : "closed") as Answer };
      endTurn(id, result.answer !== "unavailable");
      // Without a finger, the password is next.
      if (result.answer === "unavailable") passwordToo && this.trouble(whyNot(said.code));
      else if (result.answer !== "closed") this.trouble(null);
      return result;
    });
  }

  // ---- Held calls

  /** `asked` if a person pressed the button for it, and not just because it was held. */
  public ask(approval: PendingApproval, wholeCall: string, { asked = false, offerPass = false } = {}): void {
    if (!this.on || this.closed || this.current?.id === approval.id || this.offering === approval.id) return;
    this.drop(approval.id);
    // A call that is too long for the popup needs the button that shows all of it.
    const waiting = { approval, reason: popupText(approval, wholeCall), asked, offerPass: offerPass && showsAll(wholeCall), passwordToo: false };
    if (asked) this.queue.unshift(waiting);
    else this.queue.push(waiting);
    this.next();
  }

  /** The call was decided elsewhere, or its time is up. */
  public close(id: string): void {
    this.drop(id);
    if (this.current?.id === id || this.offering === id) this.current?.child?.kill("SIGKILL");
    if (this.offering === id) this.offering = undefined;
  }

  public stop(): void {
    this.closed = true;
    clearTimeout(this.timer);
    this.queue.length = 0;
    this.offering = undefined;
    this.current?.child?.kill("SIGKILL");
  }

  private drop(id: string): void {
    const at = this.queue.findIndex((w) => w.approval.id === id);
    if (at >= 0) this.queue.splice(at, 1);
  }

  private next(): void {
    clearTimeout(this.timer);
    if (this.closed) return;
    // Nothing can be approved then, so nothing asks for it either.
    if (this.queue.length > 0 && this.isKilled()) this.queue.length = 0;
    const next = this.queue[0];
    if (!next || this.current || this.offering) return;
    const { approval, reason, asked, offerPass, passwordToo } = next;
    const left = Date.parse(approval.expiresAt) - Date.now();
    // Where macOS takes a password too, its own button for that is in the place of the other one.
    const other = passwordToo ? undefined : offerPass ? "Don't ask for 1 hour" : "See the whole call";
    const shown = this.show(approval.id, { reason, no: "Deny", other, passwordToo, ms: Math.max(0, left) }, asked ? ASKED_A_MINUTE : POPUPS_A_MINUTE);
    if (shown === "wait") {
      this.timer = setTimeout(() => this.next(), LOOK_MS);
      return;
    }
    this.queue.shift();
    if (shown === "enough") {
      approval.touchId = "enough";
      return this.next();
    }
    approval.touchId = "asking";
    const killed = setInterval(() => { if (this.isKilled()) this.close(approval.id); }, LOOK_MS);
    void shown.then(async ({ answer }) => {
      if (answer === "open" && offerPass && approval.status === "pending") await this.askForPass(next);
      clearInterval(killed);
      delete approval.touchId;
      if (answer === "approved" || answer === "denied") this.onDecision(approval.id, answer, passwordToo ? "mac-password" : "touch-id");
      else if (answer === "open" && !offerPass) this.openPage(this.pageUrl());
      else if (answer === "unavailable" && !passwordToo && approval.status === "pending" && this.unchanged()) this.queue.unshift({ ...next, passwordToo: true });
      this.next();
    });
  }

  /** The button alone isn't a yes. This asks for the finger, and says what it is for. After a no, the call asks again. */
  private async askForPass(waiting: Waiting): Promise<void> {
    const { approval } = waiting;
    this.offering = approval.id;
    const agreed = await this.person(passText(approval), "Cancel").then(() => true, () => false);
    const still = this.offering === approval.id;
    this.offering = undefined;
    if (!still || this.closed) return;
    if (agreed && !this.isKilled()) this.onPass();
    else if (approval.status === "pending") this.queue.unshift({ ...waiting, offerPass: false });
  }

  // ---- What only a person may do

  /**
   * Asks whether this comes from the person at this Mac, with a finger or the Mac's own password. So nobody gets
   * stuck when the lid is closed. Returns when it asked, or throws with the reason in words.
   */
  public async person(reason: string, no: string): Promise<Date> {
    if (!this.on) throw new Error("Touch ID isn't set up here. Run: npx haltwing setup");
    const end = performance.now() + 5000;
    const id = `person-${process.pid}-${performance.now()}`;
    for (;;) {
      const at = new Date();
      const shown = this.current ? "wait" : this.show(id, { reason, no, passwordToo: true, ms: PERSON_MS }, ASKED_A_MINUTE);
      if (shown === "enough") throw new Error("There were too many popups in the last minute. Try again in a minute.");
      if (shown !== "wait") {
        const { answer } = await shown;
        this.next();
        if (answer === "approved") return at;
        throw new Error(
          answer === "denied" ? "It was cancelled in the popup."
          : answer === "unavailable" ? "This Mac can't ask for your finger or your password now. Do it at the Mac itself, with its screen on."
          : "Nobody answered the popup.",
        );
      }
      if (performance.now() > end) throw new Error("Another Haltwing popup is open. Answer that one first.");
      await new Promise((r) => setTimeout(r, LOOK_MS));
    }
  }
}
