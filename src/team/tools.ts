import { spawn } from "node:child_process";
import os from "node:os";
import path from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { OWN_SECRETS } from "../proxy/mcp-stdio.js";
import { redactSecrets } from "../shields/scan-output.js";
import type { McpToolDefinition } from "../types.js";
import { LineSplitter } from "../util/lines.js";
import { spawnable } from "../util/spawnable.js";
import { shown } from "./file.js";

/** Fills in variables the way the apps do. Throws if one isn't set, because the server would then show other tools or none. */
export function fillIn(text: string, root: string, env: NodeJS.ProcessEnv = process.env): string {
  const known: Record<string, string> = { workspaceFolder: root, workspaceFolderBasename: path.basename(root), userHome: os.homedir(), pathSeparator: path.sep, "/": path.sep };
  return text.replace(/\$\{([^}]*)\}/g, (_, inner: string) => {
    if (Object.hasOwn(known, inner)) return known[inner];
    const [, name, fallback] = /^(?:env:)?([^:]*)(?::-(.*))?$/s.exec(inner) ?? [];
    const value = name === undefined ? undefined : (env[name] ?? (name === "CLAUDE_PROJECT_DIR" ? root : fallback));
    if (value === undefined) throw new Error(`it needs ${shown(name ?? inner)}, which isn't set in this terminal. Set it and run this again`);
    return value;
  });
}

const MAX_PAGES = 50;

/** Starts a server, asks which tools it has, and stops it again. Calls none of them. */
export async function askForTools(
  written: string[], { root, env = {}, timeoutMs = 60_000 }: { root: string; env?: Record<string, string>; timeoutMs?: number },
): Promise<McpToolDefinition[]> {
  const [program, ...rest] = written.map((word) => fillIn(word, root));
  const full: NodeJS.ProcessEnv = { ...process.env, CLAUDE_PROJECT_DIR: root };
  for (const name of OWN_SECRETS) delete full[name];
  for (const [key, value] of Object.entries(env)) full[key] = fillIn(String(value), root);
  const { command, args } = spawnable(program, rest);
  // A group of its own, so that what npx starts is stopped with it.
  const grouped = process.platform !== "win32";
  const child = spawn(command, args, { cwd: root, env: full, stdio: ["pipe", "pipe", "pipe"], detached: grouped });
  let errors = "";
  child.stderr.on("data", (d: Buffer) => (errors = (errors + d.toString()).slice(-2000)));
  child.stdin.on("error", () => {});
  const waiting = new Map<number, (msg: { result?: unknown; error?: { message?: unknown } }) => void>();
  const send = (msg: object) => void child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", ...msg })}\n`);
  const lines = new LineSplitter((line) => {
    let msg: { id?: unknown; method?: unknown; result?: unknown; error?: { message?: unknown } } | null;
    try {
      msg = JSON.parse(line) as typeof msg;
    } catch {
      return;
    }
    if (typeof msg !== "object" || msg === null) return;
    if (typeof msg.method === "string") {
      if (msg.id === undefined || msg.id === null) return;
      send(msg.method === "ping" ? { id: msg.id, result: {} } : { id: msg.id, error: { code: -32601, message: "Not supported" } });
    } else if (typeof msg.id === "number") waiting.get(msg.id)?.(msg);
  });
  child.stdout.on("data", (chunk: Buffer) => lines.push(chunk));

  const gone = new Promise<void>((r) => child.once("close", () => r()).once("error", () => r()));
  /** Closes its input, as an app does, and insists if it doesn't end. */
  const stop = async () => {
    child.stdin.end();
    for (const signal of ["SIGTERM", "SIGKILL"] as const) {
      await Promise.race([gone, sleep(1000)]);
      try {
        if (grouped && child.pid !== undefined) process.kill(-child.pid, signal);
        else child.kill(signal);
      } catch {
        return; // Nothing of it is left.
      }
    }
  };
  let timer: NodeJS.Timeout | undefined;
  const failed = new Promise<never>((_, reject) => {
    const last = () => {
      const text = errors.trim().split("\n").at(-1) ?? "";
      return text ? ` The last thing it said: ${shown(redactSecrets(text), 200)}` : "";
    };
    timer = setTimeout(() => reject(new Error(`it didn't answer within ${Math.round(timeoutMs / 1000)} seconds.${last()}`)), timeoutMs);
    child.on("error", (err: NodeJS.ErrnoException) => reject(new Error(err.code === "ENOENT" ? `${shown(program)} isn't installed here` : shown(err.message))));
    child.on("close", (code) => reject(new Error(`it stopped with exit code ${code}.${last()}`)));
  });
  let id = 0;
  const ask = (method: string, params: object) =>
    Promise.race([failed, new Promise<Record<string, unknown>>((resolve, reject) => {
      const mine = ++id;
      waiting.set(mine, ({ result, error }) => {
        if (error) reject(new Error(`it answered with an error: ${shown(redactSecrets(String(error.message)), 200)}`));
        else resolve((result ?? {}) as Record<string, unknown>);
      });
      send({ id: mine, method, params });
    })]);
  try {
    await ask("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "haltwing-team-pin", version: "1" } });
    send({ method: "notifications/initialized" });
    const tools: McpToolDefinition[] = [];
    let cursor: string | undefined;
    for (let page = 0; page < MAX_PAGES; page++) {
      const result = await ask("tools/list", cursor === undefined ? {} : { cursor });
      if (!Array.isArray(result.tools)) throw new Error("its list of tools can't be read");
      for (const tool of result.tools as McpToolDefinition[]) {
        if (typeof tool?.name !== "string" || !["string", "undefined"].includes(typeof tool.description)) throw new Error("its list of tools can't be read");
        tools.push(tool);
      }
      if (typeof result.nextCursor !== "string" || !result.nextCursor) return tools;
      cursor = result.nextCursor;
    }
    throw new Error("its list of tools doesn't end");
  } finally {
    clearTimeout(timer);
    failed.catch(() => {});
    await stop();
  }
}
