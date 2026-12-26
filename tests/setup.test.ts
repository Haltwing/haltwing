// `haltwing setup` edits people's own config files, so these run the real CLI in a throwaway home folder.
import "./home.js";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import test, { type TestContext } from "node:test";
import { fileURLToPath } from "node:url";
import { splitWrapped } from "../src/shields/scanner.js";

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
  assert.match(done.out, /by you and not your agent: run `haltwing passcode`/);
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
  assert.match(updated.out, /update\s+db[\s\S]*Restart the apps/);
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
import os, pty, select, sys, time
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
        time.sleep(0.1); os.write(fd, steps.pop(0)[1].encode() + b"\\r"); out += b"\\n"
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
