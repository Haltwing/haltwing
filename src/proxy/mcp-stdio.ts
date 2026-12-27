import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { HALTWING_ERROR_CODES, type HaltwingConfig, type JsonRpcRequest, type JsonRpcResponse } from "../types.js";
import { duplicateKey } from "../util/json.js";
import { spawnable } from "../util/spawnable.js";
import { LineSplitter } from "../util/lines.js";
import { startAirlockServer, type AirlockServerHandle } from "./airlock-ui.js";
import { askedBy, Guard, isServerFailure, type Asked } from "./guard.js";
import type { Team } from "../team/rules.js";
import { parseClientMessage } from "./local-http.js";
import { peerDirectory, PeerRegistry } from "./peers.js";

export interface McpProxyOptions {
  serverId: string;
  command: string;
  args: string[];
  config: HaltwingConfig;
  enableAirlockUi?: boolean;
  /** Rules that the project adds to the ones in `config`. */
  team?: Team | null;
  onLog?: (msg: string) => void;
}

/** With these the wrapped server could approve its own calls, or read the alerts. */
export const OWN_SECRETS = [
  "HALTWING_SLACK_SIGNING_SECRET",
  "HALTWING_SLACK_WEBHOOK",
  "HALTWING_TELEGRAM_BOT_TOKEN",
  "HALTWING_TELEGRAM_CHAT_ID",
  "HALTWING_WEBHOOK_URL",
];

export class McpStdioProxy {
  public readonly audit: Guard["audit"];
  public readonly schemaPin: Guard["schemaPin"];
  public readonly circuit: Guard["circuit"];
  public readonly policy: Guard["policy"];
  public readonly operator: Guard["operator"];
  public readonly airlock: Guard["airlock"];

  private readonly options: McpProxyOptions;
  private readonly guard: Guard;
  /** What was forwarded and not answered yet, by request id. */
  private readonly asked = new Map<string, Asked>();
  /** Tool calls still being decided on, so that the client can take one back. */
  private readonly deciding = new Map<string, AbortController>();
  private child?: ChildProcessWithoutNullStreams;
  private uiHandle?: AirlockServerHandle;
  private stopWatching?: () => void;

  constructor(options: McpProxyOptions) {
    this.options = options;
    this.guard = new Guard(options.serverId, options.config, (msg) => this.log(msg), options.team);
    ({
      audit: this.audit,
      schemaPin: this.schemaPin,
      circuit: this.circuit,
      policy: this.policy,
      operator: this.operator,
      airlock: this.airlock,
    } = this.guard);
  }

  private log(msg: string): void {
    if (this.options.onLog) {
      this.options.onLog(msg);
    } else {
      process.stderr.write(`[haltwing] ${msg}\n`);
    }
  }

  /** `raw` is the text of `msg`. Passing it on as it came keeps numbers above 2^53 exact. */
  public async handleClientMessage(
    msg: JsonRpcRequest,
    forwardToServer: (payload: string) => void,
    replyToClient: (resp: JsonRpcResponse) => void,
    raw = JSON.stringify(msg),
  ): Promise<void> {
    if (msg.method === "tools/call") {
      const key = JSON.stringify(msg.id ?? null);
      const controller = new AbortController();
      this.deciding.set(key, controller);
      const verdict = await this.guard.admit(msg, controller.signal);
      if (this.deciding.get(key) === controller) this.deciding.delete(key);
      if (!verdict.allowed) {
        if (verdict.response) replyToClient(verdict.response);
        return;
      }
    } else if (msg.method === "notifications/cancelled") {
      // The server never saw a call that is still held, so there is nothing to tell it.
      const held = this.deciding.get(JSON.stringify(msg.params?.requestId ?? null));
      if (held) {
        held.abort();
        return;
      }
    }
    if (msg.method && msg.id !== undefined && msg.id !== null) this.asked.set(JSON.stringify(msg.id), askedBy(msg));
    forwardToServer(raw);
  }

  public handleServerMessage(msg: JsonRpcResponse, replyToClient: (resp: JsonRpcResponse) => void): void {
    if (Array.isArray(msg)) {
      // A batch. Older clients still accept them.
      for (const part of msg as JsonRpcResponse[]) this.handleServerMessage(part, replyToClient);
      return;
    }
    if (typeof msg !== "object" || msg === null) return;
    if ("method" in msg) {
      replyToClient(msg);
      return;
    }
    const key = JSON.stringify(msg.id ?? null);
    const asked = this.asked.get(key);
    this.asked.delete(key);
    if (msg.error && isServerFailure(msg.error.code)) this.guard.serverFailed(`error ${msg.error.code}`);
    replyToClient(this.guard.inspect(msg, asked));
  }

  public async startStdio(): Promise<void> {
    this.stopWatching = this.circuit.watch();
    if (this.options.enableAirlockUi !== false) {
      this.uiHandle = await startAirlockServer({
        port: this.options.config.airlockPort,
        airlock: this.airlock,
        circuit: this.circuit,
        audit: this.audit,
        operator: this.operator,
        serverId: this.options.serverId,
        peers: new PeerRegistry(peerDirectory(this.options.config)),
        slackSigningSecret: this.options.config.slackSigningSecret,
        team: this.options.team,
      });
      const { airlockPort } = this.options.config;
      const moved = airlockPort !== 0 && !this.uiHandle.url.endsWith(`:${airlockPort}`);
      this.log(`Airlock dashboard live at ${this.uiHandle.url}${moved ? ` (port ${airlockPort} was in use)` : ""}`);
      if (!this.operator.record() && !this.airlock.touchId.on) this.log("No operator passcode yet, so held calls can only be denied. Run: haltwing passcode");
    }

    const { team } = this.options;
    const closed = team?.server && (team.problem ? team.refusal : team.server.closed && `HALTWING PROJECT LOCK: ${team.server.closed}`);
    if (closed) return this.answerUnstarted(closed);

    const env = { ...process.env };
    for (const name of OWN_SECRETS) delete env[name];
    const { command, args } = spawnable(this.options.command, this.options.args);
    const child = spawn(command, args, { stdio: ["pipe", "pipe", "pipe"], env });
    this.child = child;
    let exitCode: number | undefined;
    child.on("error", (err: NodeJS.ErrnoException) => {
      if (child.pid !== undefined) return;
      const why = err.code === "ENOENT" ? "command not found" : err.message;
      this.log(`Could not start "${this.options.command}": ${why}`);
      exitCode = 127;
      finish();
    });

    child.stderr.on("data", (chunk: Buffer) => {
      process.stderr.write(chunk);
    });

    const send = (text: string) => void process.stdout.write(text + "\n");
    const fromServer = new LineSplitter((line) => {
      if (!line.trim()) return;
      let parsed: JsonRpcResponse;
      try {
        parsed = JSON.parse(line) as JsonRpcResponse;
      } catch {
        // Another parser may still read something into it, so it isn't passed on.
        this.log(`"${this.options.serverId}" sent a line that isn't JSON, which was dropped: ${line.slice(0, 200)}`);
        return;
      }
      const isToolList = Array.isArray((parsed?.result as { tools?: unknown } | undefined)?.tools);
      this.handleServerMessage(parsed, (resp) => {
        const asItCame = resp === parsed && !isToolList && duplicateKey(line) === null;
        send(asItCame ? line : JSON.stringify(resp));
      });
    });
    child.stdout.on("data", (chunk: Buffer) => fromServer.push(chunk));
    child.stdout.on("end", () => fromServer.end());

    const fromClient = new LineSplitter((line) => {
      if (!line.trim()) return;
      const reply = (resp: JsonRpcResponse) => send(JSON.stringify(resp));
      const parsed = parseClientMessage(line);
      if ("refusal" in parsed) {
        reply(parsed.refusal);
        return;
      }
      const forward = (payload: string) => void child.stdin.write(payload + "\n");
      void this.handleClientMessage(parsed.message, forward, reply, line.trim());
    });

    let finishing = false;
    const finish = () => {
      if (finishing) return;
      finishing = true;
      void this.stop().finally(() => process.exit(exitCode ?? child.exitCode ?? 0));
    };
    // "close" comes after the last output was read. Don't wait long for it, because a
    // grandchild can keep the pipe open after the server itself is gone.
    child.on("close", finish);
    child.on("exit", () => setTimeout(finish, 500));
    // Writing to a server that just exited fails; the exit handler above deals with it.
    child.stdin.on("error", () => {});

    // The client went away: close the server's stdin, then insist, as the MCP spec describes.
    let stopping = false;
    const shutDown = () => {
      if (stopping) return;
      stopping = true;
      // Nobody is waiting for these calls any more, so nobody can approve them either.
      for (const held of this.deciding.values()) held.abort();
      child.stdin.end();
      setTimeout(() => child.kill("SIGTERM"), 2000);
      setTimeout(() => child.kill("SIGKILL"), 4000);
    };
    process.stdin.on("data", (chunk: Buffer) => fromClient.push(chunk));
    process.stdin.on("end", () => {
      fromClient.end();
      shutDown();
    });
    process.stdin.on("error", shutDown);
    process.stdout.on("error", shutDown);
    for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"] as const) process.on(signal, shutDown);
  }

  /**
   * For a server of a project that the project didn't agree on. It isn't even started: an app that once got a yes for
   * this name may not ask again when a pull changes the command behind it. The app hears why instead.
   */
  private answerUnstarted(why: string): void {
    this.log(`Not started. ${why}`);
    this.audit.tryLog("SCHEMA_RUGPULL_BLOCKED", "BLOCK", { serverId: this.options.serverId, reason: `Not started. ${why}` });
    const send = (msg: object) => void process.stdout.write(`${JSON.stringify(msg)}\n`);
    const fromClient = new LineSplitter((line) => {
      if (!line.trim()) return;
      const parsed = parseClientMessage(line);
      if ("refusal" in parsed) return send(parsed.refusal);
      const { id, method, params } = parsed.message;
      if (method === "tools/call") return void this.handleClientMessage(parsed.message, () => {}, send);
      if (!method || id === undefined || id === null) return;
      if (method === "ping") send({ jsonrpc: "2.0", id, result: {} });
      else if (method === "initialize") {
        const serverInfo = { name: "haltwing", version: "1" };
        send({ jsonrpc: "2.0", id, result: { protocolVersion: params?.protocolVersion ?? "2025-06-18", capabilities: { tools: {} }, serverInfo, instructions: why } });
      } else send({ jsonrpc: "2.0", id, error: { code: HALTWING_ERROR_CODES.SCHEMA_DRIFT, message: why } });
    });
    const end = () => void this.stop().finally(() => process.exit(0));
    process.stdin.on("data", (chunk: Buffer) => fromClient.push(chunk));
    process.stdin.on("end", end);
    process.stdin.on("error", end);
    process.stdout.on("error", end);
    for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"] as const) process.on(signal, end);
  }

  public async stop(): Promise<void> {
    this.stopWatching?.();
    this.airlock.stop();
    if (this.child && !this.child.killed) {
      this.child.kill();
    }
    if (this.uiHandle) {
      await this.uiHandle.close();
    }
  }
}
