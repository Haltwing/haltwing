import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DEFAULT_CONFIG } from "../src/config.js";
import { startLlmHttpProxy } from "../src/proxy/llm-http.js";

async function main(): Promise<void> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "haltwing-429-"));

  // Mock upstream LLM API returning HTTP 429 rate-limit errors
  let upstreamHits = 0;
  const mockApi = http.createServer((_req, res) => {
    upstreamHits++;
    res.writeHead(429, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: { message: "Rate limit exceeded (429)" } }));
  });
  await new Promise<void>((resolve) => mockApi.listen(0, "127.0.0.1", resolve));
  const mockAddr = mockApi.address();
  const mockPort = typeof mockAddr === "object" && mockAddr ? mockAddr.port : 0;

  const config = {
    ...structuredClone(DEFAULT_CONFIG),
    lockfilePath: path.join(tmpDir, "haltwing.lock.json"),
    auditLogPath: path.join(tmpDir, "haltwing.audit.jsonl"),
    killSwitchFile: path.join(tmpDir, "HALTWING_KILLSWITCH"),
    circuitBreaker: {
      maxSpendUsdPerHour: 5.0,
      maxSpendUsdPerDay: 20.0,
      maxIdenticalCallsInWindow: 20,
      maxErrorsInWindow: 3,
      windowMs: 60_000,
    },
  };

  const proxy = await startLlmHttpProxy({
    port: 0,
    upstreamBaseUrl: `http://127.0.0.1:${mockPort}`,
    config,
  });

  console.log("\n=== HALTWING DEMO 3: 429 RETRY STORM CIRCUIT BREAKER ===\n");
  console.log(`Proxy live at ${proxy.url} (max 3 upstream 429 errors before hard cutoff)\n`);

  for (let i = 1; i <= 8; i++) {
    const res = await fetch(`${proxy.url}/v1/chat/completions`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ model: "gpt-4o", messages: [{ role: "user", content: `Attempt #${i}` }] }),
    });
    const body = await res.json();
    console.log(`Attempt #${i} -> HTTP ${res.status}:`, JSON.stringify(body));
  }

  console.log(`\nSummary: Agent tried 8 calls; upstream only saw ${upstreamHits} before Haltwing severed the wire!\n`);

  await proxy.close();
  await new Promise<void>((resolve) => mockApi.close(() => resolve()));
  fs.rmSync(tmpDir, { recursive: true, force: true });
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
