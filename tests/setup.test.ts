// `haltwing setup` edits people's own config files, so these run the real CLI in a throwaway home folder.
import "./home.js";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import test, { type TestContext } from "node:test";
import { fileURLToPath } from "node:url";
import { createOperatorRecord } from "../src/shields/operator.js";
import { splitWrapped } from "../src/shields/scanner.js";
import { installedAt, planSetup, startProblem, updateFile, type SetupTarget } from "../src/setup.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLI = path.resolve(HERE, "../src/cli.js");
const MOCK_DB = path.resolve(HERE, "../examples/mock-postgres-mcp.js");
const DESKTOP = process.platform === "darwin" ? "Library/Application Support/Claude" : ".config/Claude";

function fakeHome(t: TestContext) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "haltwing home "));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  const write = (rel: string, value: unknown, mode = 0o600) => {
    const file = path.join(home, rel);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, typeof value === "string" ? value : JSON.stringify(value, null, 2) + "\n", { mode });
    return file;
  };
  const env = { PATH: process.env.PATH, HOME: home };
  const run = (...args: string[]) => {
    const r = spawnSync(process.execPath, [CLI, ...args], { cwd: home, env, encoding: "utf8", input: "" });
    return { code: r.status, out: r.stdout + r.stderr };
  };
  return { home, write, run, env };
}

const read = (file: string) => JSON.parse(fs.readFileSync(file, "utf8"));

test("setup protects every local server, and undo puts each file back exactly", (t) => {
  const { home, write, run } = fakeHome(t);
  const files = [
    write(`${DESKTOP}/claude_desktop_config.json`, { theme: "dark", mcpServers: { github: { command: "npx", args: ["-y", "gh@1.2.3"], env: { TOKEN: "t0ken" } } } }),
    write(".claude.json", {
      numStartups: 7,
      mcpServers: { github: { type: "stdio", command: "npx", args: ["-y", "gh@9.9.9"] }, web: { type: "http", url: "https://x.example/mcp" } },
      projects: { "/p/one": { mcpServers: { db: { command: "node", args: ["db.js", "--name", "prod"] } } }, "/p/two": { mcpServers: { db: { command: "node", args: ["other.js"] } } } },
    }),
    // Four spaces and no final newline, as another editor might leave it.
    write(".cursor/mcp.json", JSON.stringify({ mcpServers: { github: { command: "npx", args: ["-y", "gh@1.2.3"] } } }, null, 4), 0o644),
  ];
  const originals = files.map((f) => fs.readFileSync(f, "utf8"));

  const dry = run("setup", "--dry-run");
  assert.match(dry.out, /5 servers would be/);
  assert.match(dry.out, /not covered\s+web/);
  assert.ok(!dry.out.includes("t0ken"), "never prints values from the config");
  assert.ok(!fs.existsSync(path.join(home, ".haltwing")), "a dry run writes nothing at all");
  assert.equal(run("setup").code, 1, "without a terminal it needs --yes");
  assert.deepEqual(files.map((f) => fs.readFileSync(f, "utf8")), originals);

  const done = run("setup", "--yes");
  assert.equal(done.code, 0, done.out);
  assert.match(done.out, /by you and not your agent: run `npx haltwing passcode`/);
  assert.match(done.out, /Restart Claude Desktop, Claude Code and Cursor to finish/);
  assert.doesNotMatch(done.out, /--undo/, "an agent would pass it on, and people run the last command they see");
  const [desktop, code, cursor] = files.map(read);
  assert.equal(desktop.theme, "dark");
  assert.equal(code.numStartups, 7);
  assert.deepEqual(desktop.mcpServers.github.env, { TOKEN: "t0ken" });
  assert.deepEqual(code.mcpServers.web, { type: "http", url: "https://x.example/mcp" });
  const entries = [desktop.mcpServers.github, cursor.mcpServers.github, code.mcpServers.github, code.projects["/p/one"].mcpServers.db, code.projects["/p/two"].mcpServers.db];
  const id = (e: { args: string[] }) => e.args[e.args.indexOf("--name") + 1];
  assert.equal(new Set(entries.map(id)).size, 5, "each has its own pinned tools, even the same server in two apps");
  for (const e of entries) {
    assert.ok(splitWrapped(e.command, e.args));
    assert.ok(fs.existsSync(e.args[0]), "runs from the installed copy");
  }
  assert.equal(fs.statSync(files[0]).mode & 0o777, 0o600);
  assert.equal(fs.statSync(files[2]).mode & 0o777, 0o644);

  const again = files.map((f) => fs.readFileSync(f, "utf8"));
  assert.match(run("setup", "--yes").out, /Nothing needed changing/);
  assert.deepEqual(files.map((f) => fs.readFileSync(f, "utf8")), again, "running it twice changes nothing");

  assert.equal(run("setup", "--undo", "--yes").code, 0);
  assert.deepEqual(files.map((f) => fs.readFileSync(f, "utf8")), originals);
  const backups = path.join(home, ".haltwing", "backups");
  const first = path.join(backups, fs.readdirSync(backups).sort()[0]);
  assert.equal(fs.readFileSync(path.join(first, "claude-desktop.json"), "utf8"), originals[0]);
  assert.equal(fs.statSync(path.join(first, "claude-desktop.json")).mode & 0o777, 0o600);
});

test("after an upgrade, setup moves servers to the new version, and changes nothing if the config has a mistake", (t) => {
  const { write, run } = fakeHome(t);
  const file = write(".cursor/mcp.json", { mcpServers: { db: { command: "node", args: ["db.js"], env: { A: "b" } } } });
  run("setup", "--yes");
  const current = fs.readFileSync(file, "utf8");
  const { version } = read(path.resolve(HERE, "../../package.json"));
  const at = (v: string) => current.replaceAll(`runtime/${version}/`, `runtime/${v}/`);

  fs.writeFileSync(file, at("0.0.9"));
  const config = write(".haltwing/haltwing.config.json", { circuitBreaker: { maxSpendUsdPerDay: "ten" } });
  const refused = run("setup", "--yes");
  assert.equal(refused.code, 1);
  assert.match(refused.out, /maxSpendUsdPerDay must be a number/);
  assert.equal(fs.readFileSync(file, "utf8"), at("0.0.9"));

  fs.writeFileSync(config, "{}");
  const updated = run("setup", "--yes");
  assert.match(updated.out, /update\s+db[\s\S]*Restart [A-Z].* to finish/);
  assert.equal(fs.readFileSync(file, "utf8"), current, "the same entry, running the new version");

  fs.writeFileSync(file, at("999.0.0"));
  write(".haltwing/runtime/999.0.0/dist/src/cli.js", "");
  assert.match(run("setup", "--yes").out, /protected\s+db/);
  assert.equal(fs.readFileSync(file, "utf8"), at("999.0.0"), "an old copy of the tool doesn't move them back");
  fs.writeFileSync(file, at("0.0.9"));
  run("setup", "--undo", "--yes");
  assert.deepEqual(read(file).mcpServers.db, { command: "node", args: ["db.js"], env: { A: "b" } });
});

test("setup leaves unreadable files alone, follows links, and doesn't undo what you wrapped by hand", (t) => {
  const { home, write, run } = fakeHome(t);
  const broken = write(`${DESKTOP}/claude_desktop_config.json`, '{ "mcpServers": { // comment\n } }');
  const real = write("dotfiles/mcp.json", { mcpServers: { a: { command: "node", args: ["a.js"] }, mine: { command: "npx", args: ["haltwing", "wrap", "--", "node", "b.js"] } } });
  fs.mkdirSync(path.join(home, ".cursor"));
  fs.symlinkSync(real, path.join(home, ".cursor", "mcp.json"));
  const out = run("setup", "--yes").out;
  assert.match(out, /can't be read/);
  assert.match(out, /protected\s+mine/);
  assert.equal(fs.readFileSync(broken, "utf8"), '{ "mcpServers": { // comment\n } }');
  assert.ok(fs.lstatSync(path.join(home, ".cursor", "mcp.json")).isSymbolicLink());
  assert.ok(splitWrapped(read(real).mcpServers.a.command, read(real).mcpServers.a.args));
  run("setup", "--undo", "--yes");
  assert.equal(read(real).mcpServers.a.command, "node");
  assert.deepEqual(read(real).mcpServers.mine.args.slice(0, 2), ["haltwing", "wrap"]);
});

test("a server protected by setup starts from any folder and answers", async (t) => {
  const { write, run, env } = fakeHome(t);
  const file = write(".cursor/mcp.json", { mcpServers: { db: { command: process.execPath, args: [MOCK_DB] } } });
  run("setup", "--yes");
  const { command, args } = read(file).mcpServers.db as { command: string; args: string[] };
  const child = spawn(command, args, { cwd: "/", env });
  t.after(() => child.kill());
  const line = new Promise<string>((resolve) => readline.createInterface({ input: child.stdout }).once("line", resolve));
  child.stdin.write('{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n');
  assert.match(await line, /query_db/);
  child.stdin.end();
  await new Promise((r) => child.once("exit", r));
});

test("only a real wrap counts as wrapped", () => {
  assert.equal(splitWrapped("node", ["/Users/me/haltwing-notes/server.js"]), null);
  assert.equal(splitWrapped("npx", ["haltwing", "scan"]), null);
  assert.equal(splitWrapped("npx", ["haltwing", "wrap", "--"]), null);
  assert.deepEqual(splitWrapped("npx", ["-y", "haltwing@0.1.0", "wrap", "--name", "a", "--", "node", "b.js", "--", "c"])?.inner, ["node", "b.js", "--", "c"]);
});

test("scan fails a build at the chosen level, hides secrets, and can't be made to issue runner commands", (t) => {
  const { home, write, run, env } = fakeHome(t);
  const key = `sk-ant-${"a1".repeat(20)}`;
  write("repo/app/.mcp.json", { mcpServers: { "x\n::set-env name=A::b": { command: "npx", args: ["-y", "some-mcp", "--key", key] } } });
  write("repo/clean/mcp.json", { mcpServers: { a: { command: "npx", args: ["haltwing", "wrap", "--", "npx", "-y", "some-mcp@1.2.3"] } } });
  write("repo/node_modules/dep/mcp.json", { mcpServers: { bad: { command: "npx", args: [key] } } });
  const scan = (extra: Record<string, string>, ...args: string[]) => {
    const r = spawnSync(process.execPath, [CLI, "scan", ...args], { cwd: path.join(home, "repo"), env: { ...env, ...extra }, encoding: "utf8" });
    return { code: r.status, out: r.stdout, all: r.stdout + r.stderr };
  };
  assert.equal(scan({}, "--repo").code, 0, "reports only, unless told to fail");
  assert.equal(scan({}, "--repo", "--fail-on", "critical").code, 1);
  assert.equal(scan({}, "clean/mcp.json", "--fail-on", "low").code, 0);
  assert.equal(scan({}, "--fail-on", "nope").code, 1);

  const json = scan({}, "--repo", "--json");
  const reports = JSON.parse(json.out) as Array<{ source: string; findings: Array<{ code: string }> }>;
  assert.equal(reports.length, 2, "skips node_modules");
  assert.ok(reports[0].findings.some((f) => f.code === "HARDCODED_SECRET"));

  const ci = scan({ GITHUB_ACTIONS: "true" }, "--repo", "--fail-on", "high");
  assert.match(ci.out, /^::error file=app\/\.mcp\.json,line=\d+,title=Haltwing%3A HARDCODED_SECRET::/m);
  assert.ok(!/^::set-env/m.test(ci.out));
  for (const text of [json.all, ci.all]) assert.ok(!text.includes(key));

  write("repo/broken/mcp.json", "{ nope");
  assert.equal(scan({}, "--repo", "--fail-on", "critical").code, 2, "an unreadable file can't pass");
  assert.equal(run("scan").code, 0);
});

// Node has no pseudo-terminal of its own. The CI machines and macOS developer tools have Python.
const TYPE_INTO_TERMINAL = `
import os, pty, select, signal, sys, time
# "prompt=>answer", or "prompt=>answer=>shell command to run before answering"
steps = [s.split("=>") for s in sys.argv[1].split("|")]
pid, fd = pty.fork()
if pid == 0: os.execvp(sys.argv[2], sys.argv[2:])
out, end = b"", time.time() + 15
while time.time() < end:
    if select.select([fd], [], [], 0.1)[0]:
        try: data = os.read(fd, 4096)
        except OSError: break
        if not data: break
        out += data
    if steps and steps[0][0].encode() in out[-200:]:
        step = steps.pop(0)
        if len(step) > 2: os.system(step[2])
        time.sleep(0.1); os.write(fd, step[1].encode() + b"\\r"); out += b"\\n" * 200
if time.time() >= end: os.kill(pid, signal.SIGKILL)
os.waitpid(pid, 0)
sys.stdout.buffer.write(out)
`;

test("the passcode is never shown while typing it, and only works in a terminal", (t) => {
  const { home, write, run, env } = fakeHome(t);
  assert.equal(run("passcode").code, 1);
  if (spawnSync("python3", ["-c", "import pty"]).status !== 0) return t.skip("needs python3");
  write(".cursor/mcp.json", { mcpServers: { a: { command: "node", args: ["a.js"] } } });
  const type = (steps: string, ...args: string[]) =>
    spawnSync("python3", ["-c", TYPE_INTO_TERMINAL, steps, process.execPath, CLI, ...args], { cwd: home, env, encoding: "utf8" }).stdout;
  const out = type("[Y/n]=>y|characters:=>correct horse battery|Again:=>correct horse battery", "setup");
  assert.match(out, /Passcode set/, out);
  assert.ok(!out.includes("correct horse"), out);

  run("kill", "incident");
  assert.match(type("Passcode:=>wrong passcode!!", "reset"), /still on/);
  const reset = type("Passcode:=>correct horse battery", "reset");
  assert.match(reset, /Kill switch cleared/);
  assert.ok(!reset.includes("correct horse"));
  assert.equal(run("verify-audit").code, 0);
});

// ---- Touch ID

/** The commands of macOS that `setup` uses, as far as it needs them. The app they make always says "approved". */
function fakeMac(home: string, env: Record<string, string | undefined>, touchId = "true") {
  const bin = path.join(home, "mac");
  fs.mkdirSync(bin);
  const tool = (name: string, body: string) => fs.writeFileSync(path.join(bin, name), `#!/bin/bash\n${body}\n`, { mode: 0o755 });
  tool("osascript", `echo ${touchId}`);
  tool("osacompile", `mkdir -p "$4/Contents/MacOS" "$4/Contents/Resources"; cp "$5" "$4/Contents/Resources/script"; echo '{}' > "$4/Contents/Info.plist"
printf '#!/bin/bash\\nif [ -n "$HW_CHECK" ]; then echo "{\\\\"answer\\\\":\\\\"available\\\\"}"; else echo "$HW_REASON" >> "%s"; echo "{\\\\"answer\\\\":\\\\"approved\\\\"}"; fi\\n' "${path.join(home, "asked")}" > "$4/Contents/MacOS/applet"; chmod +x "$4/Contents/MacOS/applet"`);
  tool("sips", `cp "$4" "$6"`);
  tool("plutil", `[ "$2" = json ] && echo '{"CFBundleIconName":"x","NSCameraUsageDescription":"x"}'; exit 0`);
  tool("codesign", "exit 0");
  env.PATH = `${bin}${path.delimiter}${env.PATH}`;
  return { tool, app: path.join(home, ".haltwing", "touch-id", "Haltwing.app"), asked: () => { try { return fs.readFileSync(path.join(home, "asked"), "utf8"); } catch { return ""; } } };
}

const onlyOnMac = process.platform === "darwin" ? false : "Touch ID is a thing of the Mac";
const oneServer = (write: (rel: string, value: unknown) => string) => write(".cursor/mcp.json", { mcpServers: { a: { command: "node", args: ["a.js"] } } });

test("setup turns on Touch ID after a yes, needs no passcode then, and undo takes it back", { skip: onlyOnMac }, (t) => {
  const { home, write, run, env } = fakeHome(t);
  const file = oneServer(write);
  const before = fs.readFileSync(file, "utf8");
  const mac = fakeMac(home, env);
  const dry = run("setup", "--dry-run");
  assert.match(dry.out, /would also turn on Touch ID/);
  assert.ok(!fs.existsSync(path.join(home, ".haltwing")));

  const done = run("setup", "--yes");
  assert.equal(done.code, 0, done.out);
  assert.match(done.out, /Touch ID is on/);
  assert.match(done.out, /You need no passcode/);
  assert.doesNotMatch(done.out, /Still to do|can only be denied/);
  assert.ok(fs.existsSync(mac.app));
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(mac.app, "Contents/Info.plist"), "utf8")), { CFBundleName: "Haltwing", CFBundleIdentifier: "com.haltwing.touchid", LSUIElement: true });
  assert.match(fs.readFileSync(path.join(mac.app, "Contents/Resources/script"), "utf8"), /evaluatePolicyLocalizedReasonReply/);
  assert.match(run("setup").out, /Nothing needed changing/, "asks nothing the second time");
  assert.equal(mac.asked(), "", "and nobody was asked for a finger");

  // With the lid closed it stays on.
  mac.tool("osascript", "echo false");
  assert.equal(run("setup", "--yes").code, 0);
  assert.ok(fs.existsSync(mac.app));

  const undone = run("setup", "--undo", "--yes");
  assert.match(undone.out, /Touch ID is off again/);
  assert.ok(!fs.existsSync(path.dirname(mac.app)));
  assert.equal(fs.readFileSync(file, "utf8"), before);
});

test("without Touch ID, with the setting off or when the app can't be made, setup asks for a passcode as before", { skip: onlyOnMac }, (t) => {
  const { home, write, run, env } = fakeHome(t);
  oneServer(write);
  const mac = fakeMac(home, env, "false");
  assert.match(run("setup", "--yes").out, /run `npx haltwing passcode` in a terminal/);

  mac.tool("osascript", "echo true");
  mac.tool("codesign", "echo no such thing >&2; exit 1");
  const failed = run("setup", "--yes");
  assert.equal(failed.code, 0, failed.out);
  assert.match(failed.out, /couldn't be turned on.*no such thing/s);
  assert.match(failed.out, /run `npx haltwing passcode` in a terminal/);
  assert.deepEqual(fs.readdirSync(path.dirname(mac.app)), [], "nothing half made is left");

  mac.tool("codesign", "exit 0");
  const config = path.join(home, ".haltwing", "haltwing.config.json");
  fs.writeFileSync(config, JSON.stringify({ ...read(config), touchId: false }));
  const off = run("setup", "--yes");
  assert.match(off.out, /Touch ID stays off, because of "touchId": false/);
  assert.match(off.out, /run `npx haltwing passcode` in a terminal/);
  assert.ok(!fs.existsSync(mac.app));
  fs.writeFileSync(config, JSON.stringify({ ...read(config), touchId: "no" }));
  assert.match(run("setup", "--yes").out, /touchId must be true or false/);
});

test("in a terminal setup asks first, and with Touch ID on a first passcode needs a person too", { skip: onlyOnMac }, (t) => {
  const { home, write, run, env } = fakeHome(t);
  if (spawnSync("python3", ["-c", "import pty"]).status !== 0) return t.skip("needs python3");
  oneServer(write);
  const mac = fakeMac(home, env);
  const type = (steps: string, ...args: string[]) =>
    spawnSync("python3", ["-c", TYPE_INTO_TERMINAL, steps, process.execPath, CLI, ...args], { cwd: home, env, encoding: "utf8" }).stdout;
  const passcode = "characters:=>correct horse battery|Again:=>correct horse battery";
  const no = type(`server? [Y/n]=>y|Touch ID? [Y/n]=>n|${passcode}`, "setup");
  assert.match(no, /Passcode set/, no);
  assert.ok(!fs.existsSync(mac.app));

  fs.rmSync(path.join(home, ".haltwing", "operator.json"));
  const yes = type("Touch ID? [Y/n]=>y", "setup");
  assert.match(yes, /Touch ID is on/, yes);
  assert.match(yes, /Restart your AI apps/);
  assert.doesNotMatch(yes, /New passcode/);

  assert.match(type(passcode, "passcode"), /asks if this is you[^]*Passcode set[^]*Restart your AI apps/);
  assert.match(mac.asked(), /^set a first passcode/);
  run("kill");
  assert.match(type("Enter to use Touch ID:=>correct horse battery", "reset"), /Kill switch cleared/);
  run("kill");
  assert.match(type("Enter to use Touch ID:=>", "reset"), /A popup asks[^]*Kill switch cleared/);
  assert.match(mac.asked(), /let your agents run again/);
});

// ---- An app that is open while setup runs

/** A Claude Code config, and a way to change it as the app does while it is open. */
function openApp(t: TestContext) {
  const { home, write, run, env } = fakeHome(t);
  const db = { type: "stdio", command: "node", args: ["db.js"], env: {} };
  const file = write(".claude.json", { numStartups: 1, mcpServers: { db } });
  const target: SetupTarget = { client: "Claude Code", agentId: "claude-code", file };
  const at = path.join(home, ".haltwing");
  const edit = (change: (root: { numStartups: number; mcpServers: Record<string, unknown> }) => void) => {
    const root = read(file);
    change(root);
    fs.writeFileSync(file, JSON.stringify(root, null, 2) + "\n");
  };
  const plan = () => planSetup([target], installedAt(at), false, at);
  return { home, write, run, env, file, db, edit, plan, at };
}

test("setup goes on when the app writes to its file meanwhile, and keeps what it wrote", async (t) => {
  const { file, edit, plan, at } = openApp(t);
  const [shown] = plan();
  edit((root) => void (root.numStartups = 2));
  let reads = 0;
  const replan = () => {
    const plans = plan();
    if (++reads <= 2) edit((root) => void (root.numStartups = 10 + reads)); // Between reading and writing
    return plans;
  };
  const confirm = () => assert.fail("the servers are the same, so there is nothing to ask");
  const { backup, problem } = await updateFile(shown, { replan, confirm, home: at, waitMs: 1 });
  assert.equal(problem, undefined);
  assert.equal(read(file).numStartups, 12);
  assert.ok(splitWrapped(read(file).mcpServers.db.command, read(file).mcpServers.db.args));
  assert.equal(read(backup!).numStartups, 12, "the copy is of what was replaced");
});

test("setup gives up on a file that never stands still, and leaves it alone", async (t) => {
  const { file, edit, plan, at } = openApp(t);
  const [shown] = plan();
  let n = 100;
  const replan = () => {
    const plans = plan();
    edit((root) => void (root.numStartups = n++));
    return plans;
  };
  const { backup, problem } = await updateFile(shown, { replan, confirm: async () => true, home: at, waitMs: 1 });
  assert.equal(backup, undefined);
  assert.match(problem!, /Claude Code kept writing to it/);
  assert.equal(n, 105, "a few tries");
  assert.deepEqual([read(file).numStartups, read(file).mcpServers.db.command], [104, "node"]);

  let extra = 0;
  const others = () => {
    edit((root) => void (root.mcpServers[`x${extra++}`] = { command: "node", args: [] }));
    return plan();
  };
  assert.match((await updateFile(shown, { replan: others, confirm: async () => true, home: at, waitMs: 1 })).problem!, /servers keep changing/);
});

test("setup asks again if the servers are other ones, and says plainly what it left out", (t) => {
  if (spawnSync("python3", ["-c", "import pty"]).status !== 0) return t.skip("needs python3");
  const { home, write, env, file, db } = openApp(t);
  const next = path.join(home, "next.json");
  fs.writeFileSync(next, JSON.stringify({ numStartups: 5, mcpServers: { db, extra: { type: "stdio", command: "node", args: ["extra.js"], env: {} } } }));
  write(".cursor/mcp.json", { mcpServers: { files: { command: "node", args: ["files.js"] } } });
  write(".haltwing/operator.json", createOperatorRecord("correct horse battery"));
  const steps = `2 servers? [Y/n]=>y=>cp '${next}' '${file}'|2 servers? [Y/n]=>n`;
  const no = spawnSync("python3", ["-c", TYPE_INTO_TERMINAL, steps, process.execPath, CLI, "setup"], { cwd: home, env, encoding: "utf8" }).stdout;
  assert.match(no, /servers are not the ones listed above any more:[\s\S]*protect\s+extra/, no);
  assert.match(no, /Restart Cursor to finish/);
  assert.match(no, /NOT updated:[\s\S]*\.claude\.json[\s\S]*said no/);
  assert.doesNotMatch(no, /Restart the apps above/);
  assert.equal(fs.readFileSync(file, "utf8"), fs.readFileSync(next, "utf8"), "not touched after a no");
});

test("undo brings back the exact text, also of a file in another layout", (t) => {
  const { write, run } = fakeHome(t);
  const text = '{\r\n  "mcpServers": {\r\n    "a": { "command": "node" },\r\n    "b": { "command": "node", "args": ["b.js", 8080], "env": { "A": "1" } }\r\n  }\r\n}\r\n';
  const file = write(".cursor/mcp.json", text);
  run("setup", "--yes");
  assert.notEqual(fs.readFileSync(file, "utf8"), text);
  run("setup", "--undo", "--yes");
  assert.equal(fs.readFileSync(file, "utf8"), text);

  run("setup", "--yes");
  const changed = read(file);
  changed.mcpServers.c = { command: "node", args: ["c.js"] };
  fs.writeFileSync(file, JSON.stringify(changed, null, 2));
  run("setup", "--undo", "--yes");
  assert.deepEqual(read(file).mcpServers.c, { command: "node", args: ["c.js"] }, "what was added since stays");
  assert.deepEqual(read(file).mcpServers.a.command, "node");
});

test("a start that takes too long is named as that", (t) => {
  const { write } = fakeHome(t);
  const launcher = write("slow", "#!/bin/sh\nexec sleep 5\n", 0o755);
  assert.match(startProblem({ launcher, cli: "x", config: "x" }, 1000)!, /took longer than 1 seconds to start.*Run setup again/);
});

test("setup says which remote servers it doesn't cover, with a command that works, and never shows a key", async (t) => {
  const { home, write, run, env } = fakeHome(t);
  const upstream = http.createServer((req, res) => {
    req.resume().on("end", () => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { tools: [{ name: `asked ${req.url}`, inputSchema: { type: "object" } }] } }));
    });
  });
  await new Promise<void>((resolve) => upstream.listen(0, resolve));
  t.after(() => upstream.close());
  // An address that is this computer, but doesn't look like it.
  const far = `http://[::ffff:7f00:1]:${(upstream.address() as { port: number }).port}/mcp`;
  const file = write(".cursor/mcp.json", {
    mcpServers: {
      db: { command: "node", args: ["db.js"] },
      far: { url: far },
      zap: { url: "https://mcp.zap.example/api/s/NjZmYz0aBc/mcp?token=leaktoken&leakname&read_only=true", headers: { Authorization: "Bearer leakheader" } },
      login: { url: "https://leakuser:leakpass@login.example/lowercasebutlongleak" },
      old: { type: "sse", url: "https://old.example/events?key=leakold" },
      mine: { url: "http://localhost:8800" },
    },
  });
  write(".claude.json", { mcpServers: { far: { type: "http", url: far }, db: { type: "http", url: "https://db.example/mcp" } } });

  for (const args of [["--dry-run"], ["--yes"]]) {
    const { out, code } = run("setup", ...args);
    assert.equal(code, 0, out);
    assert.match(out, /NOT covered: 5 remote servers\. They run somewhere else/);
    assert.doesNotMatch(out, /leak|NjZm/, "no part of an address that could be a key");
    assert.match(out, /--upstream 'https:\/\/mcp\.zap\.example\/api\/s\/HIDDEN\/mcp\?token=HIDDEN&HIDDEN&read_only=true'/);
    assert.match(out, /--name db-remote .*'https:\/\/db\.example\/mcp'/, "not the name of the local server, whose tools are pinned");
    assert.match(out, /far {2}\(Claude Code, Cursor\)/, "once for both apps");
    assert.match(out, /old {2}\(Cursor\)\n.*older SSE protocol/);
    assert.match(out, /not checked\s+mine/);
    const ports = [...out.matchAll(/--port (\d+)/g)].map((m) => m[1]);
    assert.equal(new Set(ports).size, 4);
    assert.equal(out.includes("Run setup first"), args[0] === "--dry-run");
  }
  assert.equal(read(file).mcpServers.far.url, far, "their entries stay as they are");
  assert.doesNotMatch(run("setup", "--undo", "--dry-run").out, /NOT covered/);

  const command = /npx (haltwing mcp-http --name far .*)/.exec(run("setup", "--dry-run").out)![1];
  const proxy = spawn("sh", ["-c", `exec "$NODE" "$CLI" ${command.replace(/^haltwing /, "").replace(/--port \d+/, "--port 0")} --no-ui`], { cwd: home, env: { ...env, NODE: process.execPath, CLI } });
  t.after(() => proxy.kill());
  const url = await new Promise<string>((resolve, reject) => {
    let out = "";
    const listen = (chunk: Buffer) => {
      out += chunk;
      const at = /listening on (\S+)/.exec(out);
      if (at) resolve(at[1]);
    };
    proxy.stdout.on("data", listen);
    proxy.stderr.on("data", listen);
    proxy.on("exit", () => reject(new Error(out)));
  });
  const answer = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }) });
  assert.match(await answer.text(), /asked \/mcp/);
});

test("pressing Enter at the question of --undo keeps the protection", (t) => {
  if (spawnSync("python3", ["-c", "import pty"]).status !== 0) return t.skip("needs python3");
  const { home, env, write, run } = fakeHome(t);
  const file = write(".cursor/mcp.json", { mcpServers: { db: { command: "node", args: ["db.js"] } } });
  run("setup", "--yes");
  const undo = (answer: string) =>
    spawnSync("python3", ["-c", TYPE_INTO_TERMINAL, `[y/N]=>${answer}`, process.execPath, CLI, "setup", "--undo"], { cwd: home, env, encoding: "utf8" }).stdout;
  const kept = undo("");
  assert.match(kept, /Take Haltwing away from 1 server\? Nothing checks its calls then/);
  assert.match(kept, /Nothing was changed/);
  assert.ok(read(file).mcpServers.db.args.includes("wrap"));
  assert.match(undo("y"), /Haltwing is out of these settings\. Restart Cursor to finish/);
  assert.deepEqual(read(file).mcpServers.db, { command: "node", args: ["db.js"] });
});
