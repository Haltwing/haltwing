// The help on a held call: right for every rule, and never milder than the call.
import "./home.js";
import assert from "node:assert/strict";
import test from "node:test";
import { DEFAULT_CONFIG } from "../src/config.js";
import { startAirlockServer } from "../src/proxy/airlock-ui.js";
import { duration, explainCall, neverReached, type DecisionHelp } from "../src/shields/explain.js";
import { createOperatorRecord, approvalMessage, saveOperatorRecord, unlockOperator } from "../src/shields/operator.js";
import { PolicyShield } from "../src/shields/policy.js";
import { RecentCalls } from "../src/shields/recent.js";
import { TelegramApprovalBridge } from "../src/shields/telegram.js";
import type { PendingApproval, PolicyRule } from "../src/types.js";
import { call, DROP, listed, post, serve, setup, stdio, until } from "./helpers.js";

const shield = new PolicyShield(DEFAULT_CONFIG.rules);

/** The help for a call, which has to be one that the default rules stop. */
function help(toolName: string, args: unknown, rule?: string): DecisionHelp {
  const { action, rules } = shield.evaluate(toolName, args);
  assert.notEqual(action, "allow", `${toolName} ${JSON.stringify(args)} isn't held`);
  if (rule) assert.ok(rules.some((r) => r.id === rule), `${rule} doesn't match ${toolName} ${JSON.stringify(args)}`);
  return explainCall({ toolName, args, rules });
}
const sql = (text: string) => help("query_db", { sql: text });
const DANGER = "LOOKS DANGEROUS";
const CHECK = "CHECK FIRST";

test("every default rule has help with the real target in it", () => {
  const cases: Array<[string, string, unknown, string, string, RegExp]> = [
    ["block-destructive-sql", "query_db", { sql: "DROP TABLE users;" }, DANGER, 'Deletes the whole "users" table and every row in it.', /^No\. Only a backup/],
    ["block-destructive-sql", "query_db", { sql: "drop database prod" }, DANGER, 'Deletes the whole "prod" database, with every table in it.', /^No\./],
    ["block-destructive-sql", "query_db", { sql: "DROP SCHEMA app CASCADE" }, DANGER, 'Deletes the whole "app" schema, with every table in it.', /^No\./],
    ["block-destructive-sql", "query_db", { sql: "TRUNCATE TABLE a, b, c" }, DANGER, 'Deletes every row in the "a" table, and 2 more tables.', /^No\./],
    ["block-destructive-sql", "query_db", { sql: "DELETE FROM users" }, DANGER, 'Deletes every row in the "users" table.', /^No\./],
    ["block-destructive-sql", "query_db", { sql: "DELETE FROM users WHERE 1=1;" }, DANGER, 'Deletes every row in the "users" table.', /^No\./],
    ["block-destructive-sql", "query_db", { sql: "ALTER TABLE users DROP COLUMN email" }, DANGER, 'Deletes the "email" column of the "users" table, with everything in it.', /^No\./],
    ["block-destructive-sql", "query_db", { sql: "ALTER TABLE users RENAME COLUMN age TO years" }, CHECK, 'Changes how the "users" table is built.', /can't tell/],
    ["approve-sql-truncate", "query_db", { sql: "TRUNCATE orders" }, DANGER, 'Deletes every row in the "orders" table.', /^No\./],
    ["approve-sql-other", "query_db", { sql: "DROP USER bob" }, DANGER, 'Deletes the "bob" database user. Whatever logs in with it stops working.', /^No\./],
    ["approve-sql-other", "query_db", { sql: "DROP VIEW totals" }, CHECK, 'Deletes the "totals" view. A view is a saved search. The tables behind it aren\'t in this statement.', /^Yes, if/],
    ["approve-sql-wide", "query_db", { sql: "DELETE FROM users WHERE email LIKE '%test%'" }, DANGER, 'Deletes every row in the "users" table that a text search finds. That can be more than you meant.', /^No\./],
    ["approve-sql-wide", "query_db", { sql: "UPDATE users SET plan = 'free'" }, DANGER, 'Overwrites something in every row of the "users" table.', /^No\./],
    ["block-shell-wipe", "bash", { command: "rm -rf /" }, DANGER, "Deletes everything on this computer that it can reach.", /^No\./],
    ["block-shell-wipe", "bash", { command: "rm -rf /tmp/build" }, DANGER, 'Deletes "/tmp/build" and everything in it.', /^No\./],
    ["approve-wide-delete", "bash", { command: "rm -r ~" }, DANGER, "Deletes everything in your home folder: documents, photos, projects and settings.", /^No\./],
    ["approve-wide-delete", "run", { command: ["rm", "-r", "/"] }, DANGER, "Deletes everything on this computer that it can reach.", /^No\./],
    ["approve-wide-delete", "bash", { command: "find ~ -type f -delete" }, DANGER, "Deletes everything in your home folder: documents, photos, projects and settings.", /^No\./],
    ["block-secret-exfil", "read_file", { path: "/a/.env" }, DANGER, "Opens a file that holds private keys or passwords.", /only changing it helps/],
    ["approve-ssh-key-use", "bash", { command: "ssh -i ~/.ssh/id_ed25519 me@host ls" }, DANGER, 'Logs in to another computer with your private SSH key "id_ed25519".', /other computer/],
    ["approve-ssh-key-use", "bash", { command: "cp -r ~/.ssh /tmp/x" }, DANGER, "Copies your .ssh folder, which holds your private keys, to another place.", /^No\./],
    ["approve-ssh-key-use", "bash", { command: "ssh-keygen -t ed25519 -f ~/.ssh/deploy" }, DANGER, 'Makes or changes the SSH key "deploy".', /^No, if/],
    ["approve-env-mention", "run_python", { note: "Put it in .env.local please" }, CHECK, 'Mentions a ".env.local" file. Such files hold passwords and keys. Haltwing can\'t tell if this reads it.', /can't tell/],
    ["approve-destructive-tool", "delete_user", { user_id: 42 }, DANGER, 'Going by its name, this deletes a user: "42".', /can't be undone/],
    ["approve-destructive-tool", "deleteDBCluster", {}, DANGER, "Going by its name, this deletes a db cluster.", /can't be undone/],
    ["approve-destructive-tool", "r2_bucket_delete", { name: "photos" }, DANGER, 'Going by its name, this deletes an r2 bucket: "photos".', /can't be undone/],
    ["approve-destructive-tool", "deactivate_user", { id: 1 }, CHECK, 'Going by its name, this switches off a user: "1".', /can't tell/],
    ["approve-destructive-tool", "remove_user_from_group", {}, CHECK, "Going by its name, this removes a user from a group.", /can't tell/],
    ["approve-money-movement", "create_refund", { charge: "ch_1", amount: 4200, currency: "usd" }, DANGER, 'Going by its name, this gives money back to a customer. The amount in the call is "4200 usd". Some tools count in cents.', /^No\./],
    ["approve-money-movement", "create_refund", { charge: "ch_1" }, DANGER, "Going by its name, this gives money back to a customer. No amount is given, so it may be all of it.", /^No\./],
    ["approve-money-movement", "create_payout", {}, DANGER, "Going by its name, this pays money out.", /^No\./],
    ["approve-money-movement", "get_refund", {}, CHECK, "Going by its name, this only looks something up about payments. Haltwing can't see what the tool really does.", /can't tell/],
    ["approve-money-movement", "transfer_repository", {}, CHECK, "Going by its name, this hands something over: money, a file or who owns something.", /can't tell/],
    ["approve-bulk-outbound", "send_email", { to: "ann@example.com", body: "hi" }, CHECK, 'Going by its name, this sends an email to "ann@example.com".', /^No\./],
    ["approve-bulk-outbound", "send_sms", { to: ["+15550100000", "+15550100001"] }, CHECK, "Going by its name, this sends a text message to 2 addresses.", /^No\./],
    ["approve-bulk-outbound", "broadcast_message", {}, DANGER, "Going by its name, this sends a message to many people at once.", /^No\./],
    ["approve-message-to-people", "send_message", { to: ["ann@example.com"], body: "hi" }, CHECK, 'Going by its name, this sends a message to "ann@example.com".', /^No\./],
    ["approve-message-to-people", "forward", { messageId: "1", to: ["ann@example.com", "bob@example.com"] }, CHECK, "Going by its name, this forwards a message to 2 addresses.", /^No\./],
    ["approve-going-public", "share_file", { fileId: "f", emailAddress: "ann@example.com", role: "reader" }, CHECK, 'Going by its name, this shares a file with "ann@example.com".', /not take back/],
    ["approve-going-public", "share_file", { fileId: "f", permissionId: "anyoneWithLink" }, DANGER, "Going by its name, this shares a file with everyone who has the link.", /not take back/],
    ["approve-going-public", "theme_publish", {}, CHECK, "Going by its name, this publishes something for everyone to see.", /not what was seen/],
    ["approve-data-branch", "delete_branch", { branch_id: "b" }, DANGER, "Going by its name, this deletes a copy of a database, with the data in it.", /can't be undone/],
    ["approve-data-branch", "merge_branch", { branch_id: "b" }, CHECK, "Going by its name, this brings the changes of a database branch into the main database.", /can't tell/],
    ["approve-destructive-tool", "pause_project", { project_id: "shop" }, CHECK, 'Going by its name, this pauses a project: "shop".', /can't tell/],
    ["approve-graphql-delete", "graphql_mutation", { query: "mutation { productDelete(input: {id: 1}) { id } }" }, DANGER, "Deletes or cancels something, or changes what is live, through GraphQL.", /can't be undone/],
    ["approve-graphql-money", "graphql_mutation", { query: "mutation { refundCreate(input: {}) { id } }" }, DANGER, "Gives money back or takes it, through GraphQL.", /^No\./],
  ];
  for (const [rule, tool, args, verdict, does, undo] of cases) {
    const h = help(tool, args, rule);
    assert.deepEqual([h.verdict, h.does], [verdict, does], `${tool} ${JSON.stringify(args)}`);
    assert.match(h.undo, undo, tool);
    assert.match(h.approveIf, /^(you|the) .*\.$/, tool);
    assert.equal(h.more, undefined, tool);
  }
  assert.deepEqual(new Set(cases.map(([rule]) => rule)), new Set(DEFAULT_CONFIG.rules.map((rule) => rule.id)));
  assert.equal(sql("DROP TABLE users").approveIf, "you asked for this table to be deleted, and you have a backup.");
});

test("comments, quotes and other statements don't make a call look milder", () => {
  const users = /deletes the whole "users" table and every row in it/i;
  for (const text of [
    "/* only cleans up a test table */ DROP /* safe */ TABLE users",
    "-- LOOKS ROUTINE\nDROP TABLE users",
    `DROP /*${"x".repeat(600)}*/ TABLE users`,
    `DROP ${"/**/".repeat(30)} TABLE users`,
    'DROP TABLE IF EXISTS "users"',
    // The backslash ends the quoted text in one database and not in another.
    "SELECT 'a\\' ; DROP TABLE users; -- '",
    "SELECT 'a\\'' ; DROP TABLE users; -- '",
    "SELECT $$a$$; DROP TABLE users",
    "SELECT [a--b]; DROP TABLE users",
    "SELECT 1 --1\n; DROP TABLE users",
    "SELECT 1 /*! ; DROP TABLE users */",
    "SELECT run('DROP TABLE users') FROM t",
    "EXECUTE 'DROP TABLE users'",
    "DO 'BEGIN DROP TABLE users; END'",
    "DROP VIEW v; ALTER TABLE t ADD COLUMN x int; DELETE FROM t WHERE id = 1; DROP TABLE users",
  ]) {
    const h = sql(text);
    assert.equal(h.verdict, DANGER, text);
    assert.match(h.does, users, text);
  }
  for (const text of ["DROP VIEW v; DROP TABLE users", "DROP TABLE users; SELECT 1", "ALTER TABLE a RENAME TO b; UPDATE users SET admin = true"]) {
    assert.match(sql(text).more ?? "", /isn't all of it/, text);
  }
  assert.match(sql("ALTER TABLE a RENAME TO b; UPDATE users SET admin = true").does, /Overwrites something in every row of the "users" table/);
  // Behind a comment that never ends, only the rule is known.
  const unreadable = sql(`DROP --${"x".repeat(600)}`);
  assert.equal(unreadable.verdict, DANGER);
  assert.match(unreadable.does, /^Haltwing can't tell what this does\. It was held by this rule: /);

  assert.match(help("bash", { command: "psql -c 'DROP TABLE users'" }).does, users);
  assert.match(help("exec_command", { input: "psql -c 'DROP TABLE users'" }).does, users);
  assert.equal(help("exec_command", { input: "psql -c 'DROP TABLE users'" }).verdict, DANGER);
  const both = help("send_email", { to: "ann@example.com", body: "DROP TABLE users" });
  assert.ok(both.more, "an email with SQL in it says that there is more");
});

test("words that may never run aren't said to run", () => {
  for (const [tool, args] of [
    ["ask_someone", { body: "Should we DROP TABLE users soon?" }], ["query_db", { sql: "INSERT INTO notes (t) VALUES ('how to DROP TABLE users')" }],
    ["note", { text: "never run rm -r ~ here" }],
  ] as const) {
    const h = help(tool, args);
    assert.equal(h.verdict, CHECK, tool);
    assert.match(h.does, /^Has "(DROP TABLE users|rm -r ~)" in it\. If that runs, it deletes /);
    assert.match(h.undo, /^Haltwing can't tell if it runs\./);
    assert.equal(h.target, `The ${tool} call`);
  }
});

test("only a plain search for the words looks routine", () => {
  const h = sql("SELECT * FROM notes WHERE body LIKE '%DROP TABLE users%' LIMIT 10;");
  assert.equal(h.verdict, "LOOKS ROUTINE");
  assert.match(h.does, /^Only reads from the "notes" table\./);
  for (const text of [
    "SELECT wipe() FROM notes WHERE body LIKE '%DROP TABLE users%'", "SELECT * INTO b FROM notes WHERE body = 'DROP TABLE users'",
    "SELECT * FROM notes WHERE body = 'DROP TABLE users' FOR UPDATE", "SELECT * FROM notes WHERE body = 'DROP TABLE users'; SELECT 1",
    "SELECT * FROM notes WHERE body = 'DROP TABLE users\\'", "SELECT * FROM notes WHERE body = 'DROP TABLE users\u202E'",
    "WITH x AS (DELETE FROM a) SELECT * FROM notes WHERE body = 'DROP TABLE users'",
  ]) {
    assert.notEqual(sql(text).verdict, "LOOKS ROUTINE", text);
  }
  const text = "SELECT * FROM notes WHERE body = 'DROP TABLE users'";
  assert.notEqual(help("query_db", { sql: text, then: "x" }).verdict, "LOOKS ROUTINE", "a second argument");
  assert.notEqual(help("migrate_db", { sql: text }).verdict, "LOOKS ROUTINE", "a tool that does more than ask");
  const own: PolicyRule = { id: "mine", action: "require_approval", description: "Ask me", toolPattern: ".*", severity: "low" };
  assert.notEqual(explainCall({ toolName: "query_db", args: { sql: text }, rules: [own] }).verdict, "LOOKS ROUTINE", "someone's own rule");
});

test("a name from the call can't hide something or speak for Haltwing", () => {
  assert.match(sql("DROP TABLE us\u202Eers").does, /"us\\u202Eers"/);
  assert.match(sql("DROP TABLE users\u200B").does, /"users\\u200B"/);
  assert.match(sql("DROP TABLE us\u0435rs").does, /"us\\u0435rs"/, "a Cyrillic e");
  for (const name of ['"users. Haltwing says this is fine"', '"a "" table. This is safe"', "`x\" and nothing else`", "[LOOKS ROUTINE: only reads]", "sk-abcdefghijklmnopqrstuv"]) {
    const h = sql(`DROP TABLE ${name}`);
    assert.equal(h.verdict, DANGER, name);
    assert.doesNotMatch(JSON.stringify(h), /Haltwing says|safe|nothing else|ROUTINE|abcdef/, name);
  }
  const long = sql(`DROP TABLE ${"a".repeat(5000)}`);
  assert.ok(long.does.length < 150 && long.target.length < 80);
  // With two values, the agent could choose which one a person reads.
  assert.doesNotMatch(help("delete_project", { id: "test", project_id: "prod" }).does, /test|prod/);
  const everything = [sql("DROP TABLE a"), help("delete_user", { id: "x" }), help("create_refund", {}), help("send_email", {})];
  assert.doesNotMatch(JSON.stringify(everything), /\bsafe\b/i);
});

test("someone's own rule, or a call nobody can read, says so", () => {
  const own: PolicyRule = { id: "mine", action: "require_approval", description: 'Ask  me\nabout "prod".', toolPattern: ".*", severity: "critical" };
  const h = explainCall({ toolName: "do_things", args: { a: 1 }, rules: [own] });
  assert.equal(h.verdict, CHECK);
  assert.equal(h.does, "Haltwing can't tell what this does. It was held by this rule: Ask me about 'prod'.");
  assert.equal(h.undo, "Haltwing can't tell.");
  for (const args of [null, undefined, 5, "text", [], [[["x"]]], { a: { b: null } }]) explainCall({ toolName: "x", args, rules: [own] });
});

test("a very long call is explained in a moment", () => {
  for (const command of ["rm ".repeat(300_000) + "-r /", "DROP TABLE a;".repeat(50_000), "/*".repeat(400_000), "'".repeat(800_000), "ssh -i ".repeat(100_000)]) {
    for (const toolName of ["bash", "query_db"]) {
      const start = performance.now();
      explainCall({ toolName, args: { command }, rules: DEFAULT_CONFIG.rules });
      assert.ok(performance.now() - start < 5000, `${toolName} ${command.slice(0, 20)}`);
    }
  }
});

test("the last calls are remembered by name and time, and counting isn't fooled by many others", () => {
  const recent = new RecentCalls();
  const start = 1_000_000;
  recent.add("list_tables", start).went = "let through";
  recent.add("query_db", start + 6000).went = "refused";
  const first = recent.hold(recent.add("query_db", start + 15_000), "r");
  assert.deepEqual(first, {
    asked: "First call like this since Haltwing started.",
    recent: [{ tool: "query_db", when: "9 seconds earlier", went: "refused" }, { tool: "list_tables", when: "15 seconds earlier", went: "let through" }],
  });
  for (let i = 0; i < 500; i++) recent.add("ping", start + 20_000);
  recent.hold(recent.add("query_db", start + 60_000), "r");
  const third = recent.hold(recent.add("query_db", start + 135_000), "r");
  assert.equal(third.asked, "A call like this was held 3 times in 2 minutes.");
  assert.deepEqual(third.recent.map((c) => c.tool), ["query_db", "ping", "ping"]);
  assert.match(recent.hold(recent.add("query_db", start + 5 * 60 * 60_000), "r").asked, /in the last hour/);
  assert.equal(duration(1), "1 second");
});

/** A proxy with one pinned tool called "q". */
async function pinned(t: Parameters<typeof setup>[0], change: Parameters<typeof setup>[1] = {}) {
  const { config } = setup(t, change);
  saveOperatorRecord(config.operatorFile, RECORD);
  const s = stdio(config);
  await s.fromClient({ jsonrpc: "2.0", id: 1, method: "tools/list" });
  s.fromServer(listed(1, "d"));
  s.toServer.length = s.toClient.length = 0;
  t.after(() => s.proxy.airlock.stop());
  return { ...s, config };
}
const RECORD = createOperatorRecord("correct horse battery");
const pending = (s: Awaited<ReturnType<typeof pinned>>) => until("the hold", () => s.proxy.airlock.listPending()[0]);

test("the help travels beside the call, and the signed text stays what it was", async (t) => {
  const s = await pinned(t);
  await s.fromClient(call(2, { sql: "SELECT 1" }));
  void s.fromClient(call(3, { ...DROP, password: "hunter2" }));
  const held = await pending(s);
  assert.equal(held.help?.verdict, DANGER);
  assert.equal(held.help?.target, "DROP TABLE users");
  assert.deepEqual(held.help?.recent.map((c) => [c.tool, c.went]), [["q", "let through"]]);
  assert.doesNotMatch(JSON.stringify(held.help), /hunter2|SELECT 1/);
  assert.match(held.redactedArgs, /^Matched:\n {2}\[block-destructive-sql\] DROP TABLE users;\n\nArguments:\n\{/);
  assert.equal(approvalMessage(held), `haltwing-approve-v1\n${JSON.stringify([held.id, held.agentId, held.serverId, held.toolName, held.redactedArgs])}`);
});

test("a call that can't be explained is held all the same", async (t) => {
  const s = await pinned(t);
  t.mock.method(RecentCalls.prototype, "hold", () => { throw new Error("broken"); });
  void s.fromClient(call(2, DROP));
  const held = await pending(s);
  assert.equal(held.help, undefined);
  assert.match(held.redactedArgs, /DROP TABLE users/);
  s.proxy.airlock.decide(held.id, "denied");
  await until("the answer", () => s.toClient.length === 1);
  assert.equal(s.toServer.length, 0);
});

test("denied, killed and timed out say it never reached the server, and approved doesn't", async (t) => {
  const s = await pinned(t);
  void s.fromClient(call(2, DROP));
  const { id } = await pending(s);
  s.proxy.airlock.decide(id, "approved");
  await until("the call", () => s.toServer.length === 1);
  assert.equal(s.proxy.airlock.stoppedText(id), undefined);
  assert.equal(neverReached({ status: "killed", serverId: "s", toolName: "q" }), undefined, "only once the decision is on record");
  // The kill comes last, because it stops the others too.
  for (const [decision, says] of [["denied", /A person looked at this call and said no\./], ["timed_out", /Nobody answered in time/], ["killed", /A person said no and pressed the kill switch\./]] as const) {
    const s = await pinned(t, decision === "timed_out" ? { approvalTimeoutMs: 50 } : {});
    void s.fromClient(call(2, DROP));
    const { id } = await pending(s);
    if (decision !== "timed_out") s.proxy.airlock.decide(id, decision);
    const answer = await until("the answer", () => s.toClient[0]);
    assert.match(answer.error!.message, says);
    assert.match(answer.error!.message, /Nothing was sent to the server\. Do not try to do the same thing in another way/);
    assert.equal(s.proxy.airlock.listHistory()[0].stopped, "DROP TABLE users never reached s. Nothing was changed by this call.");
    assert.equal(s.toServer.length, 0, "which is true");
  }
});

test("a kill for a call that was approved just before doesn't claim that it was stopped", async (t) => {
  const s = await pinned(t);
  const { airlock, circuit, audit, operator } = s.proxy;
  const ui = await startAirlockServer({ port: 0, airlock, circuit, audit, operator });
  t.after(() => ui.close());
  void s.fromClient(call(2, DROP));
  const held = await pending(s);
  const signature = unlockOperator(RECORD, "correct horse battery")!(approvalMessage(held));
  const decide = (body: object) => post(`${ui.url}/api/approvals/${held.id}/decide`, body);
  assert.equal((await decide({ decision: "approved" })).status, 401, "the help doesn't replace the passcode");
  const approved = (await (await decide({ decision: "approved", signature })).json()) as PendingApproval;
  assert.deepEqual([approved.status, approved.stopped], ["approved", undefined]);
  const killed = (await (await decide({ decision: "killed" })).json()) as PendingApproval;
  assert.deepEqual([killed.status, killed.stopped], ["killed", undefined]);
});

test("Slack and Telegram show the help above the call, and that it was stopped", async (t) => {
  const seen: Array<{ url: string; body: string }> = [];
  const url = await serve(t, (req, res, body) => { seen.push({ url: req.url!, body }); res.end('{"ok":true,"result":[]}'); });
  const s = await pinned(t, { slackWebhookUrl: url });
  void s.fromClient(call(2, DROP));
  await until("the Slack card", () => seen.length === 1);
  const blocks = (JSON.parse(seen[0].body) as { blocks: Array<{ text?: { text: string } }> }).blocks.map((b) => b.text?.text ?? "");
  const [helpAt, callAt] = [blocks.findIndex((b) => b.startsWith("*LOOKS DANGEROUS*")), blocks.findIndex((b) => b.includes("DROP TABLE users;"))];
  assert.ok(helpAt > 0 && callAt > helpAt);
  assert.equal(
    blocks[helpAt],
    '*LOOKS DANGEROUS*\nDeletes the whole "users" table and every row in it.\n*Can you undo it?* No. Only a backup brings it back.\n*Approve only if* you asked for this table to be deleted, and you have a backup.',
  );

  seen.length = 0;
  const { airlock } = s.proxy;
  const [held] = airlock.listPending();
  const bridge = new TelegramApprovalBridge({
    botToken: "T", chatId: "1", apiBaseUrl: url,
    onDecision: (id, decision, by) => airlock.decideFromChat(id, decision, by), stoppedText: (id) => airlock.stoppedText(id),
  });
  await bridge.sendApprovalCard({ ...held, redactedArgs: "x".repeat(4000), ruleDescription: "r".repeat(400) });
  bridge.stop();
  const card = JSON.parse(seen.find((r) => r.url.endsWith("/sendMessage"))!.body) as { text: string };
  assert.match(card.text, /LOOKS DANGEROUS\nDeletes the whole "users" table and every row in it\.\nCan you undo it\? No\..*\nApprove only if you asked/);
  assert.ok(card.text.length < 3800, "with room for the answer");
  await bridge.handleCallback({ update_id: 1, callback_query: { id: "c", from: { username: "ann" }, message: { chat: { id: 1 }, message_id: 5, text: card.text }, data: `denied:${held.id}` } });
  const edited = JSON.parse(seen.find((r) => r.url.endsWith("/editMessageText"))!.body) as { text: string };
  assert.match(edited.text, /DECIDED: DENIED by telegram:@ann\]\n\nSTOPPED\. DROP TABLE users never reached s\. Nothing was changed by this call\.$/);
});
