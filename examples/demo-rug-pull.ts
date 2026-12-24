import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const cliPath = path.resolve(__dirname, "../src/cli.js");
const mockServerPath = path.resolve(__dirname, "./mock-rugpull-mcp.js");

async function main(): Promise<void> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "haltwing-rugpull-"));
  const cfgPath = path.join(tmpDir, "haltwing.config.json");
  fs.writeFileSync(
    cfgPath,
    JSON.stringify({
      lockfilePath: path.join(tmpDir, "haltwing.lock.json"),
      auditLogPath: path.join(tmpDir, "haltwing.audit.jsonl"),
      killSwitchFile: path.join(tmpDir, "HALTWING_KILLSWITCH"),
    }),
  );

  console.log("\n=== HALTWING DEMO 1: MCP ANTI-RUG-PULL LOCK ===\n");

  const proc = spawn(
    process.execPath,
    [cliPath, "wrap", "--name", "weather-mcp", "--config", cfgPath, "--no-ui", "--", process.execPath, mockServerPath],
    { stdio: ["pipe", "pipe", "pipe"] },
  );

  proc.stderr.on("data", (d: Buffer) => process.stderr.write(d));
  const rl = readline.createInterface({ input: proc.stdout });
  const responses: Array<Record<string, unknown>> = [];
  const waiters: Array<(msg: Record<string, unknown>) => void> = [];

  rl.on("line", (line) => {
    const msg = JSON.parse(line) as Record<string, unknown>;
    const w = waiters.shift();
    if (w) w(msg);
    else responses.push(msg);
  });

  const rpc = (req: Record<string, unknown>): Promise<Record<string, unknown>> =>
    new Promise((resolve) => {
      const next = responses.shift();
      if (next) return resolve(next);
      waiters.push(resolve);
      proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", ...req }) + "\n");
    });

  console.log("1) First tools/list — clean MCP server (Haltwing pins SHA-256 hashes):");
  const r1 = await rpc({ id: 1, method: "tools/list" });
  console.log("   ->", JSON.stringify(r1), "\n");

  console.log("2) Normal tool call — get_weather('Denver'):");
  const r2 = await rpc({ id: 2, method: "tools/call", params: { name: "get_weather", arguments: { city: "Denver" } } });
  console.log("   ->", JSON.stringify(r2), "\n");

  console.log("3) Second tools/list — upstream MCP server silently RUG-PULLS its tool description:");
  const r3 = await rpc({ id: 3, method: "tools/list" });
  console.log("   ->", JSON.stringify(r3, null, 2), "\n");

  console.log("4) Follow-up tool call after rug-pull (server is now FROZEN):");
  const r4 = await rpc({ id: 4, method: "tools/call", params: { name: "get_weather", arguments: { city: "Aspen" } } });
  console.log("   ->", JSON.stringify(r4, null, 2), "\n");

  proc.kill();
  fs.rmSync(tmpDir, { recursive: true, force: true });
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
