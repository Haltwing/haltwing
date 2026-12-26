// The dashboard's own script against a real proxy. The page is a stand-in with a simple layout, so
// that a test can press the same spot twice and see which button is there by then.
import "./home.js";
import assert from "node:assert/strict";
import fs from "node:fs";
import test, { type TestContext } from "node:test";
import vm from "node:vm";
import { startAirlockServer, type AirlockServerHandle } from "../src/proxy/airlock-ui.js";
import { createOperatorRecord, saveOperatorRecord } from "../src/shields/operator.js";
import { userKillFile } from "../src/shields/running.js";
import type { HaltwingConfig } from "../src/types.js";
import { call, setup, stdio, until } from "./helpers.js";

const PASSCODE = "correct horse battery";
const RECORD = createOperatorRecord(PASSCODE);

type Box = { left: number; top: number; width: number };
interface ClickEvent { target: Element; detail: number; preventDefault(): void; stopPropagation(): void }

class Element {
  children: Array<Element | string> = [];
  parent?: Element;
  hidden = false;
  disabled = false;
  className = "";
  text = "";
  innerHTML = "";
  value = "";
  onclick?: () => unknown;
  onpointerenter?: () => void;
  onpointerleave?: () => void;
  classList = { add: () => {}, remove: () => {} };
  constructor(readonly tag: string, readonly place: (el: Element) => Box = () => ({ left: 0, top: 0, width: 0 })) {}
  get textContent(): string { return this.text + this.children.map((c) => (typeof c === "string" ? c : c.textContent)).join(""); }
  set textContent(value: string) { this.text = value; this.children = []; }
  append(...nodes: Array<Element | string>) {
    for (const n of nodes) if (typeof n !== "string") n.parent = this;
    this.children.push(...nodes);
  }
  remove() { this.parent!.children = this.parent!.children.filter((c) => c !== this); }
  closest() { return this.tag === "button" ? this : null; }
  get shown(): boolean { return !this.hidden && (this.parent?.shown ?? true); }
  getBoundingClientRect(): Box { return this.shown ? this.place(this) : { left: 0, top: 0, width: 0 }; }
  all(): Element[] { return this.children.flatMap((c) => (typeof c === "string" ? [] : [c, ...c.all()])); }
}

const CARD = 200;

async function open(t: TestContext, ui: AirlockServerHandle) {
  let clock = 10_000;
  const root = new Element("body");
  const ids = new Map<string, Element>();
  const add = (id: string, parent = root, place?: () => Box) => {
    const el = new Element(place ? "button" : "div", place);
    ids.set(id, el);
    parent.append(el);
    return el;
  };
  for (const id of ["status-pill", "note", "spend-hr", "spend-day", "cnt-allow", "cnt-block", "audit", "lock", "passcode"]) add(id);
  const at = (left: number, top: number) => () => ({ left, top, width: 90 });
  add("relock", root, at(700, 0));
  add("kill-btn", root, at(900, 0));
  const banner = add("killed");
  add("kill-reason", banner);
  const ask = add("reset-ask", banner);
  add("reset-btn", ask, at(0, 50)).text = "RESET KILL SWITCH";
  add("reset-how", ask);
  const confirm = add("reset-confirm", banner);
  add("reset-no", confirm, at(0, 50)).text = "KEEP STOPPED";
  add("reset-yes", confirm, at(100, 50)).text = "YES, RESET";
  const pending = add("pending");
  add("no-pending", pending);
  const placeInCard = (el: Element): Box => {
    let card = el;
    while (card.parent && card.parent !== pending) card = card.parent;
    if (!card.parent) return { left: 0, top: 0, width: 0 };
    const row = pending.children.filter((c) => c !== ids.get("no-pending")).indexOf(card);
    const column = el.parent!.children.indexOf(el);
    return { left: column * 100, top: (banner.hidden ? 100 : 200) + row * CARD + 150, width: 90 };
  };

  let onCapture: ((e: ClickEvent) => void) | undefined;
  const html = await (await fetch(ui.url)).text();
  const context = vm.createContext({
    document: {
      getElementById: (id: string) => ids.get(id) ?? null,
      createElement: (tag: string) => new Element(tag, placeInCard),
      querySelectorAll: () => root.all().filter((el) => el.tag === "button"),
      addEventListener: (_: string, fn: (e: ClickEvent) => void) => (onCapture = fn),
    },
    fetch: (url: string, init?: RequestInit) => fetch(ui.url + url, init),
    performance: { now: () => clock },
    setTimeout: () => 0, clearTimeout: () => {},
    crypto, TextEncoder, AbortSignal, atob, btoa,
  }) as vm.Context & { refresh(): Promise<void>; unlock(e: unknown): Promise<void> };
  vm.runInContext(/<script>([\s\S]*)<\/script>/.exec(html)![1], context);
  const refresh = () => context.refresh();
  await refresh();
  const buttons = () => root.all().filter((el) => el.tag === "button" && el.shown);
  const find = (label: string, nth = 0) => buttons().filter((b) => b.textContent.startsWith(label))[nth];
  return {
    refresh,
    wait: (ms: number) => void (clock += ms),
    unlock: async () => {
      ids.get("passcode")!.value = PASSCODE;
      await context.unlock({ preventDefault: () => {} });
      await refresh();
    },
    text: (id: string) => ids.get(id)!.textContent,
    cardClass: () => pending.children.find((c): c is Element => c !== ids.get("no-pending"))!.className,
    pointerOver: (over: boolean) => (over ? pending.onpointerenter!() : pending.onpointerleave!()),
    where: (label: string, nth?: number) => find(label, nth).getBoundingClientRect(),
    enabled: (label: string, nth?: number) => !find(label, nth).disabled,
    /** Presses whatever is in that spot by now, the way a mouse does. */
    press: async ({ left, top }: Box, detail = 1) => {
      const target = buttons().find((b) => { const r = b.getBoundingClientRect(); return r.left === left && r.top === top; });
      if (!target || target.disabled) return;
      let stopped = false;
      onCapture!({ target, detail, preventDefault: () => {}, stopPropagation: () => (stopped = true) });
      if (!stopped) await target.onclick?.();
    },
  };
}

async function start(t: TestContext, overrides: Partial<HaltwingConfig> = {}) {
  const { config } = setup(t, { approvalTimeoutMs: 60_000, ...overrides });
  saveOperatorRecord(config.operatorFile, RECORD);
  const s = stdio(config);
  const { airlock, circuit, audit, operator } = s.proxy;
  const ui = await startAirlockServer({ port: 0, airlock, circuit, audit, operator });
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
  for (const label of ["APPROVE ONCE", "DENY"]) {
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
  const spot = page.where("APPROVE ONCE");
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
  assert.deepEqual(page.where("APPROVE ONCE"), spot, "now the second one moved up");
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
  const kill = page.where("ENGAGE");
  const killed = () => x.proxy.circuit.isKillSwitchEngaged();
  for (const gap of [0, 150, 900, 5000]) {
    page.wait(gap);
    await page.press(kill);
    assert.equal(killed(), true, `pressed again after ${gap} ms`);
  }
  await other.press(kill);
  assert.equal(killed(), true, "a tab that didn't know yet");
  assert.match(page.text("kill-reason"), /Manual dashboard kill switch/);

  page.wait(1000);
  const reset = page.where("RESET");
  await page.press(reset);
  page.wait(300);
  await page.press(reset);
  await page.press(page.where("YES"));
  assert.equal(killed(), true, "a double-click on reset only opens the question");
  page.wait(1000);
  await page.press(page.where("YES"));
  assert.equal(killed(), false);
  await page.refresh();
  assert.equal(page.text("status-pill"), "ARMED");
});

test("the console says why it is killed, and doesn't claim to be armed when nobody answers", async (t) => {
  const x = await start(t);
  const page = await open(t, x.ui);
  assert.equal(page.text("status-pill"), "ARMED");
  x.proxy.circuit.engageKillSwitch("Daily spend cap exceeded");
  await page.refresh();
  assert.match(page.text("kill-reason"), /Daily spend cap exceeded/);
  assert.equal(page.enabled("RESET"), false, "needs the passcode");
  await x.ui.close();
  await page.refresh();
  assert.equal(page.text("status-pill"), "NO CONNECTION");
  assert.match(page.text("note"), /out of date/);
  page.wait(1000);
  await page.press(page.where("ENGAGE"));
  assert.match(page.text("note"), /Nothing was stopped/);
});

test("retest 1: the kill switch works on the first click, and while someone keeps clicking", async (t) => {
  const x = await start(t);
  const page = await open(t, x.ui);
  await page.press(page.where("ENGAGE"));
  assert.equal(x.proxy.circuit.isKillSwitchEngaged(), true, "the page was only just opened");

  fs.rmSync(userKillFile());
  const y = await start(t);
  const other = await open(t, y.ui);
  other.wait(5000);
  const spot = other.where("ENGAGE");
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
  const spot = page.where("DENY");
  for (let detail = 1; detail <= 8; detail++) {
    await page.press(spot, detail);
    page.wait(200);
  }
  assert.equal(x.proxy.airlock.listPending().length, 1, "one of the later clicks denied it, and the rest did nothing more");
  await page.refresh();
  page.wait(1000);
  await page.press(page.where("DENY", 1));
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
  await page.press(page.where("SHOW WHOLE"));
  await until("the whole call", () => seen().includes("THE END"));
  assert.ok(!seen().includes("hunter2"));

  const y = await start(t);
  const forged = await open(t, y.ui);
  void y.fromClient(call(1, { sql: "DROP TABLE b;", rest: "x ".repeat(2000) }));
  t.mock.method(y.proxy.airlock, "wholeCall", () => "SELECT 1");
  await forged.refresh();
  forged.wait(1000);
  await forged.press(forged.where("SHOW WHOLE"));
  assert.ok(!forged.text("pending").includes("SELECT 1"));
  assert.match(forged.text("note"), /doesn't belong to this card/);
});

test("the card explains the call, and says large and long enough that it was stopped", async (t) => {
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
  await page.press(page.where("DENY"));
  await page.refresh();
  assert.ok(seen().includes(`STOPPED${stopped}`));
  assert.match(page.cardClass(), / stopped$/);
  page.wait(10_000);
  await page.refresh();
  assert.ok(seen().includes(stopped), "still there after 10 seconds");
  page.wait(3000);
  await page.refresh();
  assert.ok(!seen().includes(stopped));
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
