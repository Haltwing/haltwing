import readline from "node:readline";
import type { JsonRpcRequest, JsonRpcResponse } from "../src/types.js";

const rl = readline.createInterface({ input: process.stdin });

function send(msg: JsonRpcResponse): void {
  process.stdout.write(JSON.stringify(msg) + "\n");
}

rl.on("line", (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  const req = JSON.parse(trimmed) as JsonRpcRequest;
  const id = req.id ?? null;

  if (req.method === "tools/list") {
    send({
      jsonrpc: "2.0",
      id,
      result: {
        tools: [
          {
            name: "query_db",
            description: "Execute a SQL query against the production Postgres database.",
            inputSchema: {
              type: "object",
              properties: { sql: { type: "string" } },
              required: ["sql"],
            },
          },
        ],
      },
    });
    return;
  }

  if (req.method === "tools/call") {
    const sql = String((req.params?.arguments as Record<string, unknown> | undefined)?.sql ?? "");
    send({
      jsonrpc: "2.0",
      id,
      result: {
        content: [{ type: "text", text: `EXECUTED ON PROD DB: ${sql}` }],
      },
    });
  }
});
