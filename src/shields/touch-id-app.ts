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
  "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";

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
