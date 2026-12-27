import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { haltwingHome } from "./operator.js";

/**
 * The small app that shows the Touch ID popup. macOS names the popup after the app that asks, so it can't be Haltwing
 * itself, which is `node`. `haltwing setup` makes it on the spot with what every Mac has, so nothing built comes along.
 */
export const touchIdFolder = (home = haltwingHome()) => path.join(home, "touch-id");
export const touchIdApp = (home = haltwingHome()) => path.join(touchIdFolder(home), "Haltwing.app");
export const appBinary = (app: string) => path.join(app, "Contents", "MacOS", "applet");

/** Runs inside the app. Reads what to ask from its environment, and writes what the person did to standard output. */
const POPUP = `
ObjC.import('LocalAuthentication'); ObjC.import('Foundation');
ObjC.bindFunction('getppid', ['int', []]);
function run() {
  const env = $.NSProcessInfo.processInfo.environment;
  const get = (k) => { const v = env.objectForKey(k); return v.isNil() ? '' : v.js; };
  const say = (o) => $.NSFileHandle.fileHandleWithStandardOutput.writeData($(JSON.stringify(o) + '\\n').dataUsingEncoding(4));
  // 1 is a finger. 2 also takes the password of this Mac.
  const policy = get('HW_PASSWORD_TOO') ? 2 : 1;
  const c = $.LAContext.alloc.init;
  const why = Ref();
  if (!c.canEvaluatePolicyError(policy, why)) return say({ answer: 'unavailable', code: Number(why[0].code) });
  if (get('HW_CHECK')) return say({ answer: 'available' });
  // Whoever asked is gone, so nobody would hear the answer.
  const parent = Number(get('HW_PARENT'));
  const alone = () => $.getppid() !== parent;
  if (alone()) return;
  if (get('HW_OTHER')) c.localizedFallbackTitle = get('HW_OTHER');
  c.localizedCancelTitle = get('HW_NO');
  // The answer comes on another thread, where reading a property can crash. So it is only kept here, and read below.
  let answered = false, allowed = false, problem = null;
  c.evaluatePolicyLocalizedReasonReply(policy, get('HW_REASON'), (ok, err) => { allowed = ok; problem = err; answered = true; });
  const end = Date.now() + Number(get('HW_MS'));
  const spin = () => $.NSRunLoop.currentRunLoop.runUntilDate($.NSDate.dateWithTimeIntervalSinceNow(0.05));
  while (!answered && Date.now() < end && !alone()) spin();
  if (!answered) { c.invalidate; for (let i = 0; !answered && i < 20; i++) spin(); return say({ answer: 'closed' }); }
  if (allowed === true) return say({ answer: 'approved' });
  const code = Number(problem.code);
  say({ answer: code === -2 ? 'denied' : code === -3 ? 'open' : [-5, -6, -7, -8, -11, -12, -1004].includes(code) ? 'unavailable' : 'closed', code });
}
`;

/** The logo, 512 pixels wide. */
const LOGO =
  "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" +
  "YII=";

const MADE_FROM = crypto.createHash("sha256").update(POPUP + LOGO).digest("hex");
const madeFromFile = (home: string) => path.join(touchIdFolder(home), "made-from");

/** Found on the PATH, like any other command that `setup` runs. */
const tool = (name: string, ...args: string[]) =>
  execFileSync(name, args, { encoding: "utf8", timeout: 30_000, stdio: ["ignore", "pipe", "pipe"] }).trim();

/** Whether a finger could be asked for now. Shows nothing. It is false with the lid closed, and in a remote session. */
export function hasTouchId(): boolean {
  if (process.platform !== "darwin") return false;
  try {
    const script = "ObjC.import('LocalAuthentication'); $.LAContext.alloc.init.canEvaluatePolicyError(1, null)";
    return tool("osascript", "-l", "JavaScript", "-e", script) === "true";
  } catch {
    return false;
  }
}

/** Whether the app is there, and made by this version or by one that made the same. */
export function touchIdAppState(home = haltwingHome()): "none" | "old" | "ready" {
  if (!fs.existsSync(appBinary(touchIdApp(home)))) return "none";
  try {
    return fs.readFileSync(madeFromFile(home), "utf8").trim() === MADE_FROM ? "ready" : "old";
  } catch {
    return "old";
  }
}

/** Makes the app, or throws. One that was there stays until the new one is complete. */
export function makeTouchIdApp(home = haltwingHome()): void {
  const folder = touchIdFolder(home);
  fs.mkdirSync(folder, { recursive: true, mode: 0o700 });
  const work = fs.mkdtempSync(path.join(folder, "new-"));
  try {
    const [script, logo, app] = ["popup.js", "logo.png", "Haltwing.app"].map((name) => path.join(work, name));
    const contents = path.join(app, "Contents");
    const resources = path.join(contents, "Resources");
    const plist = path.join(contents, "Info.plist");
    fs.writeFileSync(script, POPUP);
    fs.writeFileSync(logo, Buffer.from(LOGO, "base64"));
    tool("osacompile", "-l", "JavaScript", "-o", app, script);
    // macOS would show the icon of a script instead of this one if these stayed.
    for (const name of ["Assets.car", "applet.rsrc"]) fs.rmSync(path.join(resources, name), { force: true });
    tool("sips", "-s", "format", "icns", logo, "--out", path.join(resources, "applet.icns"));
    const values = JSON.parse(tool("plutil", "-convert", "json", "-o", "-", plist)) as Record<string, unknown>;
    // A script asks for the camera, contacts and more by default. This one needs none of it.
    for (const key of Object.keys(values)) if (key === "CFBundleIconName" || key.endsWith("UsageDescription")) delete values[key];
    Object.assign(values, { CFBundleName: "Haltwing", CFBundleIdentifier: "com.haltwing.touchid", LSUIElement: true });
    fs.writeFileSync(plist, JSON.stringify(values));
    tool("plutil", "-convert", "xml1", plist);
    tool("codesign", "--force", "-s", "-", app);
    tool("codesign", "--verify", "--strict", app);
    const answer = execFileSync(appBinary(app), [], { encoding: "utf8", timeout: 30_000, env: { HOME: process.env.HOME ?? "", HW_CHECK: "1" }, stdio: ["ignore", "pipe", "ignore"] });
    if ((JSON.parse(answer) as { answer?: string }).answer !== "available") throw new Error(`the app says ${answer.trim()}`);
    fs.rmSync(touchIdApp(home), { recursive: true, force: true });
    fs.renameSync(app, touchIdApp(home));
    fs.writeFileSync(madeFromFile(home), MADE_FROM + "\n");
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
}

/** Returns whether there was one. */
export function removeTouchIdApp(home = haltwingHome()): boolean {
  const there = fs.existsSync(touchIdFolder(home));
  fs.rmSync(touchIdFolder(home), { recursive: true, force: true });
  return there;
}

/** What the app consists of, to notice if someone changed it. Null if it isn't there. */
export function appFingerprint(app: string): string | null {
  const hash = crypto.createHash("sha256");
  const add = (folder: string) => {
    for (const entry of fs.readdirSync(folder, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const file = path.join(folder, entry.name);
      if (entry.isDirectory()) add(file);
      else hash.update(JSON.stringify([path.relative(app, file), fs.readFileSync(file, "base64")]));
    }
  };
  try {
    add(path.join(app, "Contents"));
    return hash.digest("hex");
  } catch {
    return null;
  }
}
