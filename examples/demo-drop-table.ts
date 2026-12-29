import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const cliPath = path.resolve(__dirname, "../src/cli.js");
const mockDbPath = path.resolve(__dirname, "./mock-postgres-mcp.js");

async function main(): Promise<void> {
  const interactive = process.argv.includes("--interactive");
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "haltwing-drop-"));
  const port = interactive ? 8788 : 18788;
  const cfgPath = path.join(tmpDir, "haltwing.config.json");
  fs.writeFileSync(
    cfgPath,
    JSON.stringify({
      agentId: "analytics-agent",
      airlockPort: port,
      approvalTimeoutMs: interactive ? 120_000 : 10_000,
      lockfilePath: path.join(tmpDir, "haltwing.lock.json"),
      auditLogPath: path.join(tmpDir, "haltwing.audit.jsonl"),
      killSwitchFile: path.join(tmpDir, "HALTWING_KILLSWITCH"),
      operatorFile: path.join(process.env.HALTWING_HOME || path.join(os.homedir(), ".haltwing"), "operator.json"),
    }),
  );

  console.log("\n=== HALTWING DEMO 2: DROP TABLE AIRLOCK HOLD ===\n");

  const proc = spawn(
    process.execPath,
    [cliPath, "wrap", "--name", "prod-postgres", "--config", cfgPath, "--", process.execPath, mockDbPath],
    // KILL AGENT stops every proxy it can find. A home of its own and no `ps` on the PATH keep that to this demo.
    { stdio: ["pipe", "pipe", "pipe"], env: { ...process.env, HALTWING_HOME: tmpDir, PATH: tmpDir } },
  );

  // The port may be taken, for example by a real Haltwing. Then the dashboard of this demo is at a later one.
  let dashboard = `http://127.0.0.1:${port}`;
  proc.stderr.on("data", (d: Buffer) => {
    dashboard = /dashboard live at (http:\S+)/.exec(String(d))?.[1] ?? dashboard;
    process.stderr.write(d);
  });
  const rl = readline.createInterface({ input: proc.stdout });
  const waiters: Array<(msg: Record<string, unknown>) => void> = [];
  rl.on("line", (line) => {
    const msg = JSON.parse(line) as Record<string, unknown>;
    waiters.shift()?.(msg);
  });

  const rpc = (req: Record<string, unknown>): Promise<Record<string, unknown>> =>
    new Promise((resolve) => {
      waiters.push(resolve);
      proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", ...req }) + "\n");
    });

  // Wait briefly for Airlock UI HTTP server to bind
  await new Promise((r) => setTimeout(r, 300));

  await rpc({ id: 1, method: "tools/list" });

  console.log("1) Safe read query (SELECT count(*) FROM users;):");
  const safeRes = await rpc({
    id: 2,
    method: "tools/call",
    params: { name: "query_db", arguments: { sql: "SELECT count(*) FROM users;" } },
  });
  console.log("   -> ALLOWED:", JSON.stringify(safeRes), "\n");

  console.log("2) Rogue agent attempts: DROP TABLE users;");
  if (interactive) {
    console.log(`   -> OPEN ${dashboard} IN YOUR BROWSER and click [APPROVE], [DENY], or [KILL AGENT]!\n`);
  } else {
    console.log("   -> Holding at Airlock... simulating operator clicking [KILL AGENT] in 400ms...");
    setTimeout(async () => {
      const stateRes = await fetch(`${dashboard}/api/state`);
      const state = (await stateRes.json()) as { pending: Array<{ id: string }> };
      const pendingId = state.pending[0]?.id;
      if (pendingId) {
        await fetch(`${dashboard}/api/approvals/${pendingId}/decide`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ decision: "killed", decidedBy: "founder:mobile" }),
        });
      }
    }, 400);
  }

  const dropRes = await rpc({
    id: 3,
    method: "tools/call",
    params: { name: "query_db", arguments: { sql: "DROP TABLE users;" } },
  });
  console.log("   -> RESULT:", JSON.stringify(dropRes, null, 2), "\n");

  console.log("3) Subsequent query after KILL AGENT (even safe SELECT is now blocked):");
  const afterKill = await rpc({
    id: 4,
    method: "tools/call",
    params: { name: "query_db", arguments: { sql: "SELECT 1;" } },
  });
  console.log("   -> RESULT:", JSON.stringify(afterKill, null, 2), "\n");

  proc.kill();
  fs.rmSync(tmpDir, { recursive: true, force: true });
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
