// The dashboard's own script against a real proxy. The page is a stand-in with a simple layout, so
// that a test can press the same spot twice and see which button is there by then.
import "./home.js";
import assert from "node:assert/strict";
import fs from "node:fs";
import test, { type TestContext } from "node:test";
import vm from "node:vm";
import { DEFAULT_CONFIG } from "../src/config.js";
import { startAirlockServer, type AirlockServerHandle } from "../src/proxy/airlock-ui.js";
import { createOperatorRecord, saveOperatorRecord } from "../src/shields/operator.js";
import { userKillFile } from "../src/shields/running.js";
import type { HaltwingConfig } from "../src/types.js";
import { fakeTouchId, says } from "./fake-touch-id.js";
import { call, setup, stdio, until } from "./helpers.js";

const PASSCODE = "correct horse battery";
const RECORD = createOperatorRecord(PASSCODE);

type Box = { left: number; top: number; width: number };
interface PageEvent { target?: Element; detail?: number; clientX?: number; clientY?: number; key?: string; repeat?: boolean; preventDefault?(): void; stopPropagation?(): void }
type Frame = Record<string, string | number>;
/** The frames of everything that was animated. */
const moves: Frame[] = [];

class Element {
  children: Array<Element | string> = [];
  parent?: Element;
  hidden = false;
  disabled = false;
  className = "";
  text = "";
  innerHTML = "";
  style = {};
  title = "";
  href = "";
  focused = 0;
  focus() { this.focused++; }
  setAttribute() {}
  removeAttribute() {}
  cloneNode() { return new Element(this.tag); }
  replaceWith(node: Element) {
    node.parent = this.parent;
    this.parent!.children.splice(this.parent!.children.indexOf(this), 1, node);
  }
  animate(frames: Frame[]) { moves.push(...frames); return { finished: Promise.resolve() }; }
  querySelector() { return new Element("path"); }
  querySelectorAll(tag: string) { return this.all().filter((el) => el.tag === tag); }
  get isConnected(): boolean { return this.tag === "body" || Boolean(this.parent?.isConnected); }
  get offsetWidth() { return this.getBoundingClientRect().width; }
  get offsetHeight() { return 0; }
  prepend(...nodes: Element[]) { for (const n of nodes) n.parent = this; this.children.unshift(...nodes); }
  value = "";
  onclick?: () => unknown;
  onpointerenter?: () => void;
  onpointerleave?: () => void;
  classList = { add: () => {}, remove: () => {}, toggle: () => {} };
  constructor(readonly tag: string, readonly place: (el: Element) => Box = () => ({ left: 0, top: 0, width: 0 })) {}
  get textContent(): string { return this.text + this.children.map((c) => (typeof c === "string" ? c : c.textContent)).join(""); }
  set textContent(value: string) { this.text = value; this.children = []; }
  append(...nodes: Array<Element | string>) {
    for (const n of nodes) if (typeof n !== "string") n.parent = this;
    this.children.push(...nodes);
  }
  remove() { this.parent!.children = this.parent!.children.filter((c) => c !== this); }
  closest(tag: string) { return this.tag === tag ? this : null; }
  get shown(): boolean { return !this.hidden && (this.parent?.shown ?? true); }
  getBoundingClientRect() {
    const { left, top, width } = this.shown ? this.place(this) : { left: 0, top: 0, width: 0 };
    return { left, top, width, height: 40, right: left + width, bottom: top + 40 };
  }
  all(): Element[] { return this.children.flatMap((c) => (typeof c === "string" ? [] : [c, ...c.all()])); }
}

const CARD = 200;

type Storage = { getItem(key: string): string | null; setItem(key: string, value: string): void };
const storage = (saved?: string): Storage => {
  const all = new Map(saved === undefined ? [] : [["haltwing:stay", saved]]);
  return { getItem: (key) => all.get(key) ?? null, setItem: (key, value) => void all.set(key, value) };
};

async function open(t: TestContext, ui: AirlockServerHandle, { lessMotion = false, localStorage = storage() } = {}) {
  let clock = 10_000;
  let later = 0;
  const root = new Element("body");
  const ids = new Map<string, Element>();
  const add = (id: string, parent = root, place?: () => Box) => {
    const el = new Element(place ? "button" : "div", place);
    ids.set(id, el);
    parent.append(el);
    return el;
  };
  for (const id of ["status-pill", "note", "spend-hr", "spend-day", "cnt-allow", "cnt-block", "audit", "lock", "passcode", "icon", "kill-title", "kill-left", "waiting", "lockbox", "lock-title", "lock-text", "lock-command", "lock-error", "stay-row", "stay", "bar-hr", "bar-day", "cnt-error", "log-about", "arrow", "team", "trail"]) add(id);
  const at = (left: number, top: number) => () => ({ left, top, width: 90 });
  add("relock", root, at(700, 0));
  add("kill-btn", root, at(900, 0)).text = "Stop all agents";
  const passes = add("passes");
  add("passes-text", passes);
  add("ask-again", passes, at(300, 0)).text = "Ask again";
  const banner = add("killed");
  add("kill-reason", banner);
  const ask = add("reset-ask", banner);
  add("reset-btn", ask, at(0, 50)).text = "Reset kill switch";
  add("reset-how", ask);
  const confirm = add("reset-confirm", banner);
  add("reset-no", confirm, at(0, 50)).text = "Keep stopped";
  add("reset-yes", confirm, at(100, 50)).text = "Reset now";
  const pending = add("pending");
  add("no-pending", pending);
  const placeInCard = (el: Element): Box => {
    let card = el;
    while (card.parent && card.parent !== pending) card = card.parent;
    if (!card.parent) return { left: 0, top: 0, width: 0 };
    const row = pending.children.filter((c) => c !== ids.get("no-pending")).indexOf(card);
    const column = el.parent!.children.indexOf(el);
    // The card itself. Everything else that isn't a button has no size here.
    if (el === card) return { left: 0, top: (banner.hidden ? 100 : 200) + row * CARD, width: 400 };
    if (el.tag !== "button") return { left: 0, top: 0, width: 0 };
    return { left: column * 100, top: (banner.hidden ? 100 : 200) + row * CARD + (el.className.includes("whole-btn") ? 100 : 150), width: 90 };
  };

  const listeners = new Map<string, (e: PageEvent) => void>();
  const listen = (type: string, fn: (e: PageEvent) => void) => void listeners.set(type, fn);
  const fire = (type: string, e: PageEvent = {}) => {
    let stopped = false;
    listeners.get(type)!({ detail: 0, clientX: 0, clientY: 0, target: root, ...e, preventDefault: () => (stopped = true), stopPropagation: () => (stopped = true) });
    return !stopped;
  };
  const html = await (await fetch(ui.url)).text();
  const timers: Array<{ run: () => void; ms: number }> = [];
  const document = {
    title: "",
    hidden: false,
    body: root,
    getElementById: (id: string) => ids.get(id) ?? null,
    createElement: (tag: string) => new Element(tag, placeInCard),
    createElementNS: (_: string, tag: string) => new Element(tag),
    querySelector: (what: string) => (what === "header" ? new Element("header") : root.all().find((el) => `.${el.className}` === what) ?? null),
    querySelectorAll: (what: string) => root.all().filter((el) => (what === "button" ? el.tag === what : `.${el.className}` === what)),
    addEventListener: listen,
  };
  const context = vm.createContext({
    document, console,
    fetch: (url: string, init?: RequestInit) => fetch(ui.url + url, init),
    performance: { now: () => clock },
    setTimeout: (run: () => void, ms: number) => timers.push({ run, ms }), clearTimeout: () => {},
    crypto, TextEncoder, AbortSignal, atob, btoa, localStorage,
    Date: class extends Date { static now() { return Date.now() + later; } },
    addEventListener: listen, innerHeight: 900, matchMedia: () => ({ matches: lessMotion }),
  }) as vm.Context & { refresh(): Promise<void>; unlock(e: unknown): Promise<void> };
  vm.runInContext(/<script>([\s\S]*)<\/script>/.exec(html)![1], context);
  const refresh = () => context.refresh();
  await refresh();
  const buttons = () => root.all().filter((el) => el.tag === "button" && el.shown);
  const find = (label: string, nth = 0) => buttons().filter((b) => b.textContent.startsWith(label))[nth];
  return {
    refresh,
    wait: (ms: number) => void (clock += ms),
    unlock: async (passcode = PASSCODE) => {
      ids.get("passcode")!.value = passcode;
      await context.unlock({ preventDefault: () => {} });
      await refresh();
    },
    text: (id: string) => ids.get(id)!.textContent,
    el: (id: string) => ids.get(id)!,
    tab: () => ({ title: document.title, icon: decodeURIComponent(ids.get("icon")!.href) }),
    offers: (label: string) => find(label) !== undefined,
    choose: (minutes: string) => (ids.get("stay") as unknown as { onchange(e: object): void }).onchange({ target: { value: minutes } }),
    /** The clock goes on, also while the computer sleeps. Then the page looks again. */
    minutesPass: async (minutes: number) => { later += minutes * 60_000; await refresh(); },
    /** What the page put off for this long, as if that time went by. */
    timePasses: (ms: number) => timers.filter((x) => x.ms === ms).at(-1)!.run(),
    cardClass: () => pending.children.find((c): c is Element => c !== ids.get("no-pending"))!.className,
    pointerOver: (over: boolean) => (over ? pending.onpointerenter!() : pending.onpointerleave!()),
    where: (label: string, nth?: number) => find(label, nth).getBoundingClientRect(),
    enabled: (label: string, nth?: number) => !find(label, nth).disabled,
    /** Presses whatever is in that spot by now, the way a mouse does. */
    press: async ({ left, top }: Box, detail = 1) => {
      const target = buttons().find((b) => { const r = b.getBoundingClientRect(); return r.left === left && r.top === top; });
      if (!target || target.disabled) return;
      if (fire("click", { target, detail, clientX: left + 5, clientY: top + 5 })) await target.onclick?.();
    },
    /** The mouse goes to that spot, and stays there. */
    moveTo: ({ left, top }: Box, by = 0) => void fire("pointermove", { clientX: left + 5 + by, clientY: top + 5 }),
    comeBack: () => void fire("focus"),
    /** Says if the browser may do what this key does. */
    key: (key: string, target: Element = root, repeat = false) => fire("keydown", { key, target, repeat }),
    keyUp: (key: string) => fire("keyup", { key }),
    /** The keyboard goes to another button, which gets its ring. */
    ring: () => void fire("focusin"),
    button: (label: string, nth?: number) => find(label, nth),
  };
}

async function start(t: TestContext, overrides: Partial<HaltwingConfig> = {}, withPasscode = true) {
  const { config } = setup(t, { approvalTimeoutMs: DEFAULT_CONFIG.approvalTimeoutMs, ...overrides });
  if (withPasscode) saveOperatorRecord(config.operatorFile, RECORD);
  const s = stdio(config);
  const { airlock, circuit, audit, operator } = s.proxy;
  const ui = await startAirlockServer({ port: 0, airlock, circuit, audit, operator, serverId: "s" });
  t.after(() => { airlock.stop(); return ui.close().catch(() => {}); });
  let id = 0;
  const hold = async () => {
    const me = ++id;
    void s.fromClient(call(me, { sql: `DROP TABLE t${me};` }));
    await until("the hold", () => airlock.listPending().length > 0);
  };
  return { ...s, ui, hold, ran: () => s.toServer.length, answered: () => s.toClient.length };
}

test("item 1: a double-click on APPROVE, DENY or KILL decides one call, whatever moves underneath", async (t) => {
  for (const label of ["Approve once", "Deny"]) {
    for (const [gap, detail] of [[150, 2], [400, 1], [700, 1]]) {
      const x = await start(t);
      for (let i = 0; i < 3; i++) await x.hold();
      const page = await open(t, x.ui);
      await page.unlock();
      page.wait(1000);
      const spot = page.where(label);
      await page.press(spot);
      page.wait(gap);
      await page.refresh();
      await page.press(spot, detail);
      await page.refresh();
      assert.equal(x.proxy.airlock.listPending().length, 2, `${label}, second press after ${gap} ms`);
      assert.deepEqual(page.where(label), spot, "the decided card stays where it was");
    }
  }
});

test("item 1: a card that times out or goes away doesn't put another one under the mouse", async (t) => {
  const x = await start(t);
  await x.hold();
  await x.hold();
  const page = await open(t, x.ui);
  await page.unlock();
  page.wait(1000);
  const spot = page.where("Approve once");
  page.pointerOver(true);
  const [first, second] = x.proxy.airlock.listPending();
  x.proxy.airlock.decide(first.id, "denied", "someone else");
  await page.refresh();
  page.wait(13_000);
  await page.refresh();
  await page.press(spot);
  assert.equal(x.ran(), 0, "the first card is still there, and is over");

  page.pointerOver(false);
  await page.refresh();
  assert.deepEqual(page.where("Approve once"), spot, "now the second one moved up");
  await page.press(spot);
  page.wait(700);
  await page.press(spot);
  assert.equal(x.ran(), 0, "too soon for anyone to have read it");
  page.wait(200);
  await page.press(spot);
  await until("the approved call", () => x.ran() === 1);
  assert.equal(x.proxy.airlock.listHistory(5).find((a) => a.id === second.id)?.status, "approved");
});

test("item 2: pressing the kill switch again, or in a second tab, never turns it off", async (t) => {
  const x = await start(t);
  const [page, other] = [await open(t, x.ui), await open(t, x.ui)];
  await page.unlock();
  await other.unlock();
  page.wait(1000);
  other.wait(1000);
  const kill = page.where("Stop all agents");
  const killed = () => x.proxy.circuit.isKillSwitchEngaged();
  for (const gap of [0, 150, 900, 5000]) {
    page.wait(gap);
    await page.press(kill);
    assert.equal(killed(), true, `pressed again after ${gap} ms`);
  }
  await other.press(kill);
  assert.equal(killed(), true, "a tab that didn't know yet");
  assert.match(page.text("kill-reason"), /stopped on this page/);

  page.wait(1000);
  const reset = page.where("Reset kill");
  await page.press(reset);
  page.wait(300);
  await page.press(reset);
  await page.press(page.where("Reset now"));
  assert.equal(killed(), true, "a double-click on reset only opens the question");
  page.wait(1000);
  await page.press(page.where("Reset now"));
  assert.equal(killed(), false);
  await page.refresh();
  assert.equal(page.text("status-pill"), "Armed");
});

test("the console says why it is killed, and doesn't claim to be armed when nobody answers", async (t) => {
  const x = await start(t);
  const page = await open(t, x.ui);
  assert.equal(page.text("status-pill"), "Armed");
  x.proxy.circuit.engageKillSwitch("Daily spend cap exceeded");
  await page.refresh();
  assert.match(page.text("kill-reason"), /Daily spend cap exceeded/);
  assert.equal(page.enabled("Unlock below to reset"), false, "needs the passcode");
  await x.ui.close();
  await page.refresh();
  assert.equal(page.text("status-pill"), "Not connected");
  assert.match(page.text("note"), /out of date/);
  page.wait(1000);
  await page.press(page.where("Stop all agents"));
  assert.match(page.text("note"), /Nothing was stopped/);
});

test("retest 1: the kill switch works on the first click, and while someone keeps clicking", async (t) => {
  const x = await start(t);
  const page = await open(t, x.ui);
  await page.press(page.where("Stop all agents"));
  assert.equal(x.proxy.circuit.isKillSwitchEngaged(), true, "the page was only just opened");

  fs.rmSync(userKillFile());
  const y = await start(t);
  const other = await open(t, y.ui);
  other.wait(5000);
  const spot = other.where("Stop all agents");
  for (let detail = 4; detail < 7; detail++) {
    await other.press(spot, detail);
    assert.equal(y.proxy.circuit.isKillSwitchEngaged(), true, `click ${detail} in a row`);
  }
});

test("retest 1: clicks that came too soon don't use up the one that counts", async (t) => {
  const x = await start(t);
  const page = await open(t, x.ui);
  await x.hold();
  await x.hold();
  await page.refresh();
  const spot = page.where("Deny");
  for (let detail = 1; detail <= 8; detail++) {
    await page.press(spot, detail);
    page.wait(200);
  }
  assert.equal(x.proxy.airlock.listPending().length, 1, "one of the later clicks denied it, and the rest did nothing more");
  await page.refresh();
  page.wait(1000);
  await page.press(page.where("Deny", 1));
  assert.equal(x.proxy.airlock.listPending().length, 0, "a new click counts again");
});

test("retest 3: a card that is cut has a button for the whole call, and checks what it gets", async (t) => {
  const x = await start(t);
  const page = await open(t, x.ui);
  void x.fromClient(call(1, { sql: "DROP TABLE a;" }));
  void x.fromClient(call(2, { sql: "DROP TABLE b;", rest: `${"x ".repeat(2000)}THE END`, password: "hunter2" }));
  await page.refresh();
  page.wait(1000);
  const seen = () => page.text("pending");
  assert.ok(!seen().includes("THE END"));
  await page.press(page.where("Show whole"));
  await until("the whole call", () => seen().includes("THE END"));
  assert.ok(!seen().includes("hunter2"));

  const y = await start(t);
  const forged = await open(t, y.ui);
  void y.fromClient(call(1, { sql: "DROP TABLE b;", rest: "x ".repeat(2000) }));
  t.mock.method(y.proxy.airlock, "wholeCall", () => "SELECT 1");
  await forged.refresh();
  forged.wait(1000);
  await forged.press(forged.where("Show whole"));
  assert.ok(!forged.text("pending").includes("SELECT 1"));
  assert.match(forged.text("note"), /doesn't belong to this card/);
});

test("the card explains the call, and says that it was stopped only once it was", async (t) => {
  const x = await start(t);
  const page = await open(t, x.ui);
  await x.hold();
  await page.refresh();
  page.wait(1000);
  const seen = () => page.text("pending");
  for (const text of ["LOOKS DANGEROUS", 'Deletes the whole "t1" table and every row in it.', "Can you undo it?No. Only a backup", "First call like this", "Approve only ifyou asked for this table", '"sql": "DROP TABLE t1;"']) {
    assert.ok(seen().includes(text), text);
  }
  const stopped = "DROP TABLE t1 never reached s. Nothing was changed by this call.";
  assert.ok(!seen().includes(stopped), "not before it is true");
  await page.press(page.where("Deny"));
  await page.refresh();
  assert.ok(seen().includes(`Denied${stopped}`));
  assert.match(page.cardClass(), / settled denied$/);
});

test("a card without help, or with help that makes no sense, looks like it did before", async (t) => {
  const x = await start(t);
  for (const [i, help] of [undefined, { verdict: "SAFE", does: "Nothing" }, { verdict: "CHECK FIRST", does: 5, recent: [] }].entries()) {
    await x.hold();
    x.proxy.airlock.listPending()[i].help = help as never;
  }
  const page = await open(t, x.ui);
  assert.equal(page.cardClass(), "approval-card");
  assert.doesNotMatch(page.text("pending"), /SAFE|Nothing|Can you undo it/);
  assert.match(page.text("pending"), /DROP TABLE t1;.*DROP TABLE t2;.*DROP TABLE t3;/s);
});

test("while locked, a waiting call can be denied but not approved, and the page says why", async (t) => {
  const x = await start(t);
  await x.hold();
  const page = await open(t, x.ui);
  page.wait(1000);
  const waiting = () => x.proxy.airlock.listPending().length;
  assert.equal(page.offers("Approve once"), false);
  assert.ok(page.el("pending").all().filter((el) => el.text === "Approve once").every((el) => el.disabled), "hidden, and disabled too");
  assert.ok(page.el("lockbox").shown);
  assert.match(page.el("lockbox").className, /urgent/);
  assert.match(page.text("lock-title"), /can't approve yet/);

  const spot = page.where("Unlock to approve");
  await page.press(spot);
  assert.equal(page.el("passcode").focused, 1, "it only leads to the passcode box");
  assert.equal(waiting(), 1);
  assert.equal(x.ran(), 0);

  await page.unlock();
  assert.equal(page.el("lockbox").shown, false);
  assert.equal(page.offers("Unlock to approve"), false);
  page.wait(1000);
  await page.press(page.where("Approve once"));
  await until("the approved call", () => x.ran() === 1);

  await page.press(page.el("relock").getBoundingClientRect());
  page.wait(4000); // The approved card is gone by then.
  await x.hold();
  await page.refresh();
  assert.equal(page.offers("Approve once"), false, "locked again");
  page.wait(1000);
  await page.press(page.where("Deny"));
  assert.equal(waiting(), 0, "denying needs no passcode");
  assert.equal(x.ran(), 1);
});

test("the page locks itself after the time that was chosen, without an approval", async (t) => {
  const x = await start(t);
  // Undefined is a new browser. The others are not on the list.
  for (const [saved, minutes, says] of [[undefined, 30, "30 minutes"], ["10", 10, "10 minutes"], ["30", 30, "30 minutes"], ["60", 60, "1 hour"], ["600", 30, "30 minutes"], ["Infinity", 30, "30 minutes"], ["-1", 30, "30 minutes"], ["060", 30, "30 minutes"], ["", 30, "30 minutes"]] as const) {
    const page = await open(t, x.ui, { localStorage: storage(saved) });
    assert.match(page.text("lock-text"), new RegExp(`It locks itself after ${says} without an approval`), String(saved));
    assert.equal(page.el("stay").value, String(minutes));
    await page.unlock();
    await page.minutesPass(minutes - 1);
    assert.equal(page.el("lockbox").shown, false, `${saved}: a minute before`);
    await page.minutesPass(1);
    assert.ok(page.el("lockbox").shown, `${saved}: locked`);
  }
});

test("an approval starts the time again, and one that comes too late isn't signed", async (t) => {
  const x = await start(t);
  const page = await open(t, x.ui, { localStorage: storage("10") });
  await page.unlock();
  await x.hold();
  await page.refresh();
  page.wait(1000);
  const button = page.button("Approve once");
  // The computer slept, and the page didn't look since.
  const slept = page.minutesPass(10);
  await button.onclick?.();
  await slept;
  assert.equal(x.ran(), 0);
  await page.refresh();
  assert.ok(page.el("lockbox").shown);

  const other = await open(t, x.ui, { localStorage: storage("10") });
  await other.unlock();
  await other.minutesPass(1);
  other.wait(1000);
  await other.press(other.where("Approve once"));
  await until("the call", () => x.ran() === 1);
  await other.minutesPass(9);
  assert.equal(other.el("lockbox").shown, false, "10 minutes after the passcode, 9 after the approval");
  await other.minutesPass(1);
  assert.ok(other.el("lockbox").shown);
});

test("with Every time, one approval or one reset locks the page", async (t) => {
  const x = await start(t);
  const page = await open(t, x.ui, { localStorage: storage("0") });
  assert.match(page.text("lock-text"), /It locks itself after each approval/);
  await x.hold();
  await x.hold();
  await page.unlock();
  page.wait(1000);
  // Both at once, so before the page could show that it is locked.
  const both = [page.button("Approve once"), page.button("Approve once", 1)];
  await Promise.all(both.map((b) => b.onclick?.()));
  await until("the first call", () => x.ran() === 1);
  await page.refresh();
  assert.ok(page.el("lockbox").shown);
  assert.equal(x.proxy.airlock.listPending().length, 1, "the other one still needs its own click, and the passcode");
  await page.press(page.where("Stop all agents"));
  await page.refresh();
  await page.unlock();
  page.wait(1000);
  await page.press(page.where("Reset kill"));
  page.wait(1000);
  await page.press(page.where("Reset now"));
  assert.equal(x.proxy.circuit.isKillSwitchEngaged(), false);
  await page.refresh();
  assert.ok(page.el("lockbox").shown);

  await page.unlock();
  await page.minutesPass(10);
  assert.ok(page.el("lockbox").shown, "a passcode that nobody used doesn't stay either");
});

test("a longer choice needs the passcode again, a shorter one counts at once, and it is remembered", async (t) => {
  const x = await start(t);
  const shared = storage("10");
  const [page, tab] = [await open(t, x.ui, { localStorage: shared }), await open(t, x.ui, { localStorage: shared })];
  await page.unlock();
  tab.choose("60");
  assert.match(tab.text("lock-text"), /1 hour/);
  await page.minutesPass(10);
  assert.ok(page.el("lockbox").shown, "still the 10 minutes from before");
  await page.unlock();
  await page.minutesPass(20);
  assert.equal(page.el("lockbox").shown, false);
  tab.choose("10");
  await page.refresh();
  assert.ok(page.el("lockbox").shown);

  const none: Storage = { getItem: () => { throw new Error("blocked"); }, setItem: () => { throw new Error("blocked"); } };
  const strict = await open(t, x.ui, { localStorage: none });
  assert.match(strict.text("lock-text"), /30 minutes/);
  strict.choose("60");
  assert.match(strict.text("lock-text"), /1 hour/, "for as long as the page is open");
});

test("a wrong passcode says so until the next try", async (t) => {
  const x = await start(t);
  const page = await open(t, x.ui);
  assert.equal(page.el("lock-error").shown, false);
  await page.unlock("not the passcode");
  page.wait(10 * 60 * 1000);
  await page.refresh();
  assert.ok(page.el("lock-error").shown);
  assert.equal(page.text("lock-error"), "Wrong passcode.");
  assert.equal(page.el("passcode").value, "");
  await page.unlock();
  page.wait(1000);
  await page.press(page.el("relock").getBoundingClientRect());
  await page.refresh();
  assert.ok(page.el("lockbox").shown);
  assert.equal(page.text("lock-error"), "", "gone with the next try, also when it is locked again");
});

test("the clock starts at 1:50, and turns red for the last 15 seconds", async (t) => {
  const x = await start(t);
  await x.hold();
  const [held] = x.proxy.airlock.listPending();
  assert.equal(Date.parse(held.expiresAt) - Date.parse(held.createdAt), 110_000);
  const clock = async () => (await open(t, x.ui)).el("pending").all().find((el) => /^clock/.test(el.className))!;
  assert.match((await clock()).textContent, /^1:(50|4\d)left to answer$/);
  for (const [seconds, text, look] of [[75, "1:15", "clock"], [60, "1:00", "clock"], [16, "0:16", "clock"], [15, "0:15", "clock soon"], [5, "0:05", "clock soon"]] as const) {
    held.expiresAt = new Date(Date.now() + seconds * 1000 - 100).toISOString();
    const { textContent, className } = await clock();
    assert.deepEqual([textContent, className], [`${text}left to answer`, look]);
  }
});

test("the browser tab says that a call waits, and goes back to normal after", async (t) => {
  const x = await start(t);
  const page = await open(t, x.ui);
  const normal = page.tab();
  assert.equal(normal.title, "Haltwing");
  assert.match(normal.icon, /<g fill="#fff"/);

  await x.hold();
  await page.refresh();
  assert.match(page.tab().title, /^1:(50|4\d) Call waiting \| Haltwing$/);
  assert.match(page.tab().icon, />1<\/text>/);
  await x.hold();
  await page.refresh();
  assert.match(page.tab().title, /^1:(50|4\d) 2 calls waiting \| Haltwing$/);
  assert.match(page.tab().icon, />2<\/text>/);

  for (const { id } of x.proxy.airlock.listPending()) x.proxy.airlock.decide(id, "denied", "someone else");
  await page.refresh();
  assert.deepEqual(page.tab(), normal);

  x.proxy.circuit.engageKillSwitch("Daily spend cap exceeded");
  await page.refresh();
  assert.equal(page.tab().title, "Stopped | Haltwing");
  assert.notEqual(page.tab().icon, normal.icon);
  await x.ui.close();
  await page.refresh();
  assert.equal(page.tab().title, "Not connected | Haltwing");
});

test("the log says in words what happened, and still has everything behind it", async (t) => {
  const x = await start(t);
  const page = await open(t, x.ui);
  await x.hold();
  await page.refresh();
  page.wait(1000);
  await page.press(page.where("Deny"));
  page.wait(2500); // The card is in the log by then.
  x.proxy.audit.log("KILLSWITCH_ENGAGED", "BLOCK", { reason: "constructor" });
  x.proxy.audit.log("CIRCUIT_TRIPPED", "BLOCK", { code: "constructor", costUsd: "a lot" });
  x.proxy.audit.log("SOMETHING_NEW" as never, "ALLOW", { note: "from another version" });
  await page.refresh();
  const log = page.text("audit");
  const entries = x.proxy.audit.getRecent(40);
  for (const text of ["Held", "You denied it", "All agents were stopped", "SOMETHING_NEW", "from another version", ...entries.flatMap((e) => [e.event, e.hash, e.prevHash, e.timestamp])]) {
    assert.ok(log.includes(text), text);
  }
  assert.doesNotMatch(log, /native code|\[object/);
});

const lines = (page: { el(id: string): Element }) => page.el("audit").children.map((row) => ((row as Element).children[0] as Element).children.map((c) => (c as Element).textContent)[1]);
const moved = () => moves.splice(0).some((f) => (f.transform ?? "none") !== "none" || f.clipPath);

test("every ending says what is known to be true, and then goes into the audit trail as its own line", async (t) => {
  const never = "DROP TABLE t1 never reached s. Nothing was changed by this call.";
  const endings: Array<[string, (x: Awaited<ReturnType<typeof start>>, page: Awaited<ReturnType<typeof open>>) => unknown, string, string, number]> = [
    ["approved", (_, page) => page.press(page.where("Approve once")), "ApprovedDROP TABLE t1 was let through to s.The next call like this one will wait for you again.", "You approved it", 1500],
    ["denied", (_, page) => page.press(page.where("Deny")), `Denied${never}`, "You denied it", 2400],
    ["killed-one", (_, page) => page.press(page.where("Kill agent")), `All agents stopped${never}They stay stopped until you reset the kill switch.`, "You killed the agent", 2400],
    ["denied", (x) => x.proxy.airlock.decide(x.heldId()!, "denied", "slack:@ana"), `Denied by @ana in Slack${never}`, "@ana in Slack denied it", 2400],
  ];
  for (const [look, end, words, line, ms] of endings) {
    fs.rmSync(userKillFile(), { force: true });
    const x = await start(t);
    await x.hold();
    const page = await open(t, x.ui);
    await page.unlock();
    page.wait(1000);
    await end(x, page);
    await new Promise((r) => setTimeout(r, 20));
    await page.refresh();
    assert.match(page.cardClass(), new RegExp(` settled ${look}$`));
    assert.ok(page.text("pending").includes(words), page.text("pending"));
    assert.ok(!lines(page).includes(line), "the card says it first");
    if (look === "killed-one") assert.equal(page.el("killed").shown, false, "and the banner comes after it");
    page.wait(ms - 100);
    await page.refresh();
    assert.ok(page.text("pending").includes(words), `still there after ${ms - 100} ms`);
    page.wait(200);
    await page.refresh();
    assert.ok(!page.text("pending").includes(words));
    assert.ok(lines(page).includes(line), lines(page).join());
    if (look === "killed-one") assert.ok(page.el("killed").shown);
    assert.equal(x.ran(), look === "approved" ? 1 : 0);
  }
});

test("an approval doesn't claim that the call was let through before the proxy says so, or that it ran", async (t) => {
  const x = await start(t);
  await x.hold();
  t.mock.method(x.proxy.audit, "getRecent", () => []);
  const page = await open(t, x.ui);
  await page.unlock();
  page.wait(1000);
  await page.press(page.where("Approve once"));
  await until("the approved call", () => x.ran() === 1);
  await page.refresh();
  assert.match(page.text("pending"), /ApprovedIt counts for this one call only\./);
  assert.doesNotMatch(page.text("pending"), /let through to| ran\b/);
});

test("a call that nobody answered is still mentioned until someone says that they saw it", async (t) => {
  const x = await start(t, { approvalTimeoutMs: 400 });
  await x.hold();
  await x.hold();
  const page = await open(t, x.ui);
  await until("both to run out", () => x.proxy.airlock.listPending().length === 0);
  await page.refresh();
  assert.match(page.cardClass(), / settled timed_out$/);
  assert.ok(page.text("pending").includes("Nobody answeredSo it was refused. DROP TABLE t1 never reached s."));
  page.wait(4100);
  await page.refresh();
  assert.match(page.text("no-pending"), /^You missed 2 calls/);
  page.wait(60 * 60 * 1000);
  await page.refresh();
  assert.ok(page.offers("Got it"), "an hour later too");
  await page.press(page.where("Got it"));
  assert.match(page.text("no-pending"), /^Calls that match an approval rule/);
});

test("a call that its app gave up on isn't shown as denied by someone", async (t) => {
  const x = await start(t);
  await x.hold();
  const page = await open(t, x.ui);
  x.proxy.airlock.stop();
  await page.refresh();
  assert.match(page.cardClass(), / settled gone$/);
  assert.match(page.text("pending"), /Haltwing was closed/);
  assert.doesNotMatch(page.text("pending"), /system:|Denied/);
});

test("a button that came to a mouse that didn't move waits longer", async (t) => {
  const x = await start(t);
  await x.hold();
  await x.hold();
  const page = await open(t, x.ui);
  await page.unlock();
  page.wait(1000);
  const spot = page.where("Approve once");
  page.moveTo(spot);
  await page.press(spot);
  await until("the first call", () => x.ran() === 1);
  await page.refresh();
  const comesUp = async () => {
    page.wait(1600);
    await page.refresh();
    assert.deepEqual(page.where("Approve once"), spot, "the second one is there now");
  };
  await comesUp();
  page.wait(1500);
  await page.press(spot);
  assert.equal(x.ran(), 1, "1.5 seconds, and the mouse is where it was");
  page.moveTo(spot, 2);
  await page.press(spot);
  assert.equal(x.ran(), 1, "a hand that only shook");
  page.moveTo(spot, 30);
  await page.press(spot);
  await until("the second call", () => x.ran() === 2);

  await x.hold();
  await x.hold();
  await page.refresh();
  page.wait(5000);
  await page.refresh();
  page.wait(5000);
  page.moveTo(spot);
  await page.press(spot);
  await until("the third call", () => x.ran() === 3);
  await page.refresh();
  await comesUp();
  page.wait(2100);
  await page.press(spot);
  await until("the fourth call, without moving the mouse", () => x.ran() === 4);
});

test("keys that were meant for the window before this one do nothing, and work a moment later", async (t) => {
  const x = await start(t);
  const page = await open(t, x.ui);
  page.wait(10_000);
  const stop = page.button("Stop all agents");
  for (const key of ["Tab", "Enter", " "]) assert.equal(page.key(key), true, "in ordinary use");
  page.comeBack();
  for (const key of ["Tab", "Enter", " "]) assert.equal(page.key(key, stop), false, `${key}, just after coming back`);
  for (const key of ["a", "Escape", "F5", "PageDown"]) assert.equal(page.key(key), true, `${key} presses nothing, so it works`);
  const input = new Element("input");
  for (const key of ["Tab", "Enter", " "]) assert.equal(page.key(key, input), true, "the passcode can be typed at once");

  page.comeBack();
  page.key("Enter", stop);
  page.wait(1600);
  assert.equal(page.key("Enter", stop, true), false, "held down since then");
  assert.equal(page.keyUp("Enter"), false);
  assert.equal(page.key("Enter", stop), true, "a new press counts");
  assert.equal(page.key("Tab"), true);
});

test("Enter right after Tab doesn't stop all agents, and the mouse still does at once", async (t) => {
  const x = await start(t);
  const page = await open(t, x.ui);
  page.wait(5000);
  const stop = page.where("Stop all agents");
  page.ring();
  page.wait(100);
  await page.press(stop, 0);
  assert.equal(x.proxy.circuit.isKillSwitchEngaged(), false, "nobody can have seen the ring yet");
  page.wait(750);
  await page.press(stop, 0);
  assert.equal(x.proxy.circuit.isKillSwitchEngaged(), true, "the ring was there, so it is meant");

  fs.rmSync(userKillFile());
  const y = await start(t);
  const other = await open(t, y.ui);
  other.wait(5000);
  other.ring();
  await other.press(other.where("Stop all agents"));
  assert.equal(y.proxy.circuit.isKillSwitchEngaged(), true, "a click isn't held up");
});

test("with less motion, nothing moves, and everything is said all the same", async (t) => {
  for (const lessMotion of [true, false]) {
    moves.length = 0;
    fs.rmSync(userKillFile(), { force: true });
    const x = await start(t);
    await x.hold();
    const page = await open(t, x.ui, { lessMotion });
    await page.unlock();
    for (const [label, words] of [["Approve once", "Approved"], ["Deny", "Denied"], ["Kill agent", "All agents stopped"]]) {
      page.wait(1000);
      await page.press(page.where(label));
      await page.refresh();
      assert.ok(page.text("pending").includes(words));
      page.wait(3000);
      await page.refresh();
      assert.ok(!page.text("pending").includes(words));
      if (label === "Kill agent") break;
      await x.hold();
      await page.refresh();
    }
    assert.equal(moved(), !lessMotion);
  }
});

// ---- Touch ID

test("with Touch ID on the page says so, doesn't ask for a passcode, and only opens the popup", async (t) => {
  const app = fakeTouchId(t, `sleep 0.4; if [ $N = 1 ]; then ${says("closed")}; else ${says("approved")}; fi`);
  const x = await start(t, {}, false);
  const page = await open(t, x.ui);
  assert.equal(page.text("lock-title"), "Touch ID is on");
  assert.deepEqual([page.el("lock").hidden, page.el("lock-command").hidden, page.el("stay-row").hidden], [true, true, true]);
  await x.hold();
  await until("the popup", () => app.opened() === 1);
  await page.refresh();
  assert.equal(page.offers("Unlock to approve") || page.offers("Approve once"), false);
  assert.equal(page.enabled("Approve with Touch ID"), false, "a popup asks already");
  await until("its end", () => x.proxy.airlock.listPending()[0].touchId === undefined);
  await page.refresh();
  page.wait(1000);
  await page.press(page.where("Approve with Touch ID"));
  assert.equal(x.ran(), 0, "the button itself approves nothing");
  await until("the finger", () => x.ran() === 1);
  for (let i = 0; i < 3; i++) {
    await page.refresh();
    page.wait(2000);
  }
  assert.match(page.text("audit"), /You approved it with Touch ID/);

  await page.press(page.where("Stop all agents"));
  await page.refresh();
  page.wait(1000);
  await page.press(page.where("Reset kill switch"));
  assert.equal(x.proxy.circuit.isKillSwitchEngaged(), false, "one press, because the popup asks if you are sure");
  assert.equal(app.opened(), 3);
});

test("with the lid closed the page says why, and takes the passcode as before", async (t) => {
  const closed = says("unavailable", { code: -6 });
  fakeTouchId(t, closed, { check: closed });
  const x = await start(t);
  const page = await open(t, x.ui);
  await until("the check", () => x.proxy.airlock.touchId.problem);
  await x.hold();
  await page.refresh();
  assert.equal(page.text("lock-title"), "Approving needs your passcode now");
  assert.match(page.text("lock-text"), /lid closed/);
  assert.equal(page.offers("Approve with Touch ID"), false);
  await page.unlock();
  page.wait(1000);
  await page.press(page.where("Approve once"));
  await until("the call", () => x.ran() === 1);

  const y = await start(t, {}, false);
  const other = await open(t, y.ui);
  await until("the check", () => y.proxy.airlock.touchId.problem);
  await other.refresh();
  assert.match(other.text("lock-text"), /set a passcode in your own terminal/);
  assert.equal(other.el("lock-command").hidden, false);
});

test("the page says which server doesn't ask for now, and one button makes it ask again", async (t) => {
  const x = await start(t);
  const page = await open(t, x.ui);
  assert.equal(page.el("passes").hidden, true);
  x.proxy.airlock.trust.givePass();
  await page.refresh();
  assert.equal(page.el("passes").hidden, false);
  assert.match(page.text("passes-text"), /doesn't ask until .*\d/);
  page.wait(1000);
  await page.press(page.where("Ask again"));
  await until("the end of it", () => x.proxy.airlock.trust.passUntil() === null);
  await page.refresh();
  assert.equal(page.el("passes").hidden, true);
});
