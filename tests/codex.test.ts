// Codex keeps its servers in TOML, together with everything else it knows. `setup` may only touch the servers.
import "./home.js";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test, { type TestContext } from "node:test";
import { fileURLToPath } from "node:url";
import { parseToml, setTomlKeys, tomlList, tomlString } from "../src/util/toml.js";

const CLI = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../src/cli.js");

function codex(t: TestContext, text: string, env: Record<string, string> = {}) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "haltwing codex "));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  const file = path.join(env.CODEX_HOME ? path.join(home, env.CODEX_HOME) : path.join(home, ".codex"), "config.toml");
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text, { mode: 0o600 });
  const run = (...args: string[]) => {
    const r = spawnSync(process.execPath, [CLI, ...args], {
      cwd: home, encoding: "utf8", input: "", env: { PATH: process.env.PATH, HOME: home, ...(env.CODEX_HOME && { CODEX_HOME: path.dirname(file) }) },
    });
    return { code: r.status, out: r.stdout + r.stderr };
  };
  const servers = () => parseToml(fs.readFileSync(file, "utf8")).root.mcp_servers as Record<string, Record<string, unknown>>;
  return { home, file, run, servers, text: () => fs.readFileSync(file, "utf8") };
}

const EVERYTHING = `# my settings
model = "gpt-5.5"   # the good one
notes = """
[mcp_servers.fake]
command = "not a server"
"""

[projects."/Users/me/my app"]
trust_level = "trusted"

[mcp_servers.db] # the shop
command = "npx" # pinned below
args = [
  "-y",
  "db-mcp@1.2.3", # do not update
]
startup_timeout_sec = 20.5

[mcp_servers.db.env]
TOKEN = "t0ken"

[mcp_servers.bare]
command = '/opt/my tools/server'

[mcp_servers."with space"]
  command = "node"
  args = ['C:\\dir\\x.js', "a\\tb"]
  tool_timeout_sec = 300

[mcp_servers.web]
url = "https://x.example/mcp"

[tui]
theme = "dark"
since = 2026-12-27T10:00:00Z
`;

for (const [what, text] of [["", EVERYTHING], [" with Windows line ends", EVERYTHING.replace(/\n/g, "\r\n")], [" without a last line end", EVERYTHING.trimEnd()]]) {
  test(`setup covers Codex, touches only its servers, and undo gives the same file back${what}`, (t) => {
    const { run, servers, text: now, home } = codex(t, text);
    const dry = run("setup", "--dry-run");
    assert.match(dry.out, /3 servers would be/);
    assert.match(dry.out, /not covered\s+web/);
    assert.ok(!dry.out.includes("t0ken"));
    assert.equal(now(), text);

    const done = run("setup", "--yes");
    assert.equal(done.code, 0, done.out);
    assert.match(done.out, /config\.toml/);
  assert.match(done.out, /Restart Codex \(it also runs inside the ChatGPT app/);
    const { db, bare, web, "with space": spaced } = servers();
    const launcher = path.join(home, ".haltwing/bin/haltwing-node");
    assert.equal(db.command, launcher);
    assert.deepEqual((db.args as string[]).slice(1, 6), ["wrap", "--name", "db", "--agent", "codex"]);
    assert.deepEqual((db.args as string[]).slice(-4), ["--", "npx", "-y", "db-mcp@1.2.3"]);
    assert.deepEqual((bare.args as string[]).slice(-2), ["--", "/opt/my tools/server"]);
    assert.deepEqual((spaced.args as string[]).slice(-3), ["node", "C:\\dir\\x.js", "a\tb"]);
    assert.deepEqual([db, bare, spaced].map((s) => s.tool_timeout_sec), [120, 120, 300], "waits longer than a held call, and keeps a longer wait");
    assert.deepEqual({ ...(db.env as object) }, { TOKEN: "t0ken" });
    assert.equal(web.url, "https://x.example/mcp");
    for (const kept of ["# my settings", "# the good one", "# the shop", "# pinned below", 'command = "not a server"', "since = 2026-12-27T10:00:00Z"]) assert.ok(now().includes(kept), kept);

    const once = now();
    assert.match(run("setup", "--yes").out, /Nothing needed changing/);
    assert.equal(now(), once);
    assert.equal(run("setup", "--undo", "--yes").code, 0);
    assert.equal(now(), text);
  });
}

test("undo keeps what changed in the Codex config since", (t) => {
  const { run, file, text } = codex(t, EVERYTHING);
  run("setup", "--yes");
  fs.writeFileSync(file, text().replace('theme = "dark"', 'theme = "light" # new') + '\n[mcp_servers.later]\ncommand = "later"\n');
  run("setup", "--undo", "--yes");
  assert.equal(text(), EVERYTHING.replace('theme = "dark"', 'theme = "light" # new') + '\n[mcp_servers.later]\ncommand = "later"\n');
});

test("undo works without the copies too", (t) => {
  const { run, home, servers } = codex(t, EVERYTHING);
  run("setup", "--yes");
  fs.rmSync(path.join(home, ".haltwing/backups"), { recursive: true });
  assert.equal(run("setup", "--undo", "--yes").code, 0);
  assert.deepEqual([servers().db.command, servers().db.args], ["npx", ["-y", "db-mcp@1.2.3"]]);
  assert.deepEqual([servers().bare.command, servers().bare.args], ["/opt/my tools/server", []]);
});

test("servers that are written in other ways are covered as well", (t) => {
  for (const written of [
    'mcp_servers.a.command = "one"\n',
    'mcp_servers = { a = { command = "one", args = ["x"] } }\n',
    '[mcp_servers]\na = { command = "one" }\n',
    '[mcp_servers]\na.command = "one"\na.args = ["x"]\n',
  ]) {
    const { run, servers, text: now } = codex(t, written);
    const { code, out } = run("setup", "--yes");
    assert.equal(code, 0, `${written}\n${out}`);
    assert.ok((servers().a.args as string[]).includes("one"), now());
    assert.equal(servers().a.tool_timeout_sec, 120, now());
    run("setup", "--undo", "--yes");
    assert.equal(now(), written);
  }
});

test("a Codex config with a mistake is left alone and named, and nothing of it is shown", (t) => {
  for (const wrong of ['[mcp_servers.a]\ncommand = "one\n', "[mcp_servers.a]\ncommand = s3cret\n", '[mcp_servers.a]\ncommand = "a"\ncommand = "b"\n', '[mcp_servers.a]\ncommand = "a"\nargs = "s3cret"\n', '[a]\nx = 1\n[a]\ny = 2\n']) {
    const { run, text } = codex(t, wrong);
    const { code, out } = run("setup", "--yes");
    assert.equal(code, 1, out);
    assert.match(out, /NOT protected[\s\S]*config\.toml/);
    assert.ok(!out.includes("s3cret"), out);
    assert.equal(text(), wrong);
  }
});

test("servers that the ChatGPT app brings itself are left alone", (t) => {
  const own = '[mcp_servers.node_repl]\ncommand = "/Applications/ChatGPT.app/Contents/Resources/node_repl"\n\n[mcp_servers.computer-use]\ncommand = "./Codex Computer Use.app/Contents/MacOS/x"\nargs = ["mcp"]\n';
  const { run, servers, text } = codex(t, `${own}\n[mcp_servers.mine]\ncommand = "/Users/me/codex/start.sh"\n`);
  const { out } = run("setup", "--yes");
  assert.match(out, /left alone\s+node_repl  comes with the app\n\s+left alone\s+computer-use/);
  assert.ok(text().startsWith(own));
  assert.ok((servers().mine.args as string[]).includes("wrap"));
});

test("setup says so if there is no server yet", (t) => {
  assert.match(codex(t, 'model = "x"\n').run("setup", "--yes").out, /has an MCP server yet, so there is nothing to protect/);
});

test("setup follows CODEX_HOME", (t) => {
  const { run, servers } = codex(t, '[mcp_servers.a]\ncommand = "one"\n', { CODEX_HOME: "elsewhere" });
  assert.equal(run("setup", "--yes").code, 0);
  assert.ok((servers().a.args as string[]).includes("wrap"));
});

test("TOML is read the way its rules say", () => {
  const { root } = parseToml(String.raw`
a = "q\"\\\u00e9\U0001F600\x41"
b = 'raw\n'
c = """
one \
    two""${"\"\"\""}
d = ''' it's '''
"e f".g = [1_000, 0x1F, [true, "x"],]
h = { i.j = 2.5, k = [] }
[[l]]
m = 1
[[l]]
m = 2
[l.n]
o = "in the second"
`);
  const plain = JSON.parse(JSON.stringify(root)) as Record<string, unknown>;
  assert.deepEqual([plain.a, plain.b, plain.c, plain.d], ['q"\\é😀A', "raw\\n", 'one two""', " it's "]);
  assert.deepEqual([plain.h, plain.l], [{ i: { j: 2.5 }, k: [] }, [{ m: 1 }, { m: 2, n: { o: "in the second" } }]]);
  assert.deepEqual(Object.keys(parseToml("[__proto__]\nx = 1\n[constructor.prototype]\nx = 1").root), ["__proto__", "constructor"]);
  assert.equal(({} as { x?: number }).x, undefined);
});

test("what goes into TOML comes out the same", () => {
  const words = ['"', "\\", "a\nb\t", "é😀\u007f\u0001", "#x", "'''", ""];
  const doc = parseToml('[s]\ncommand = "x"');
  const text = setTomlKeys('[s]\ncommand = "x"', doc, [{ path: ["s"], key: "command", raw: tomlString(words.join("")) }, { path: ["s"], key: "args", raw: tomlList(words) }], ["command"]);
  assert.deepEqual({ ...(parseToml(text).root.s as object) }, { command: words.join(""), args: words });
});
