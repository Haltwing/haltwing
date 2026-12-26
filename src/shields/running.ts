import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { isRunning } from "../util/process.js";
import { haltwingHome, type OperatorGate } from "./operator.js";

/**
 * Every proxy of this user watches this file, whatever its config says. Only a person's kill writes it. It isn't
 * the file below, or a cap that trips under the config of `setup` would stop projects with a config of their own.
 */
export const userKillFile = () => path.join(haltwingHome(), "HALTWING_KILL_ALL");

/** The kill switch file in the config that `setup` writes. */
export const setupKillFile = () => path.join(haltwingHome(), "HALTWING_KILLSWITCH");

export interface RunningProxy {
  pid: number;
  serverId: string;
  killSwitchFile: string;
  operatorFile: string;
  /** Public key of the passcode it expects, once it has read one. It keeps that until it restarts. */
  operatorKey?: string;
}

const directory = () => path.join(haltwingHome(), "running");

let registered: { file: string; entry: RunningProxy } | undefined;

/** Lets `haltwing kill` know that this process watches the file above. Older versions don't. */
export function registerRunning(proxy: Omit<RunningProxy, "pid" | "operatorKey">): void {
  const file = path.join(directory(), `${process.pid}.json`);
  const entry: RunningProxy = {
    pid: process.pid,
    serverId: proxy.serverId,
    killSwitchFile: path.resolve(proxy.killSwitchFile),
    operatorFile: path.resolve(proxy.operatorFile),
  };
  try {
    fs.mkdirSync(directory(), { recursive: true, mode: 0o700 });
    fs.writeFileSync(file, JSON.stringify(entry), { mode: 0o600 });
  } catch {
    return; // `haltwing kill` then says that it can't tell about this one.
  }
  registered = { file, entry };
  process.on("exit", () => fs.rmSync(file, { force: true }));
}

/** Lets `haltwing reset` know which passcode this process expects. */
export function noteOperatorKey(key: string | undefined): void {
  if (!registered || !key || registered.entry.operatorKey === key) return;
  registered.entry.operatorKey = key;
  try {
    fs.writeFileSync(registered.file, JSON.stringify(registered.entry), { mode: 0o600 });
  } catch {
    // Only makes a message less exact.
  }
}

/** Running proxies that use the same passcode file, but read it before the passcode was changed. They would undo a reset. */
export function proxiesWithOtherPasscode(operator: OperatorGate): RunningProxy[] {
  const key = operator.record()?.publicKey;
  const file = path.resolve(operator.file);
  return registeredProxies().filter((r) => r.operatorFile === file && r.operatorKey !== undefined && r.operatorKey !== key);
}

/** Running proxies with a passcode file of their own. Only that passcode lets them run again. */
export const proxiesElsewhere = (operatorFile: string) => registeredProxies().filter((r) => r.operatorFile !== path.resolve(operatorFile));

export const stillOtherPasscode = (others: RunningProxy[]) =>
  `The kill switch is still on. The passcode was changed while these were running, and they would turn it back on: ${others.map((r) => r.serverId).join(", ")}. ` +
  "Quit and reopen the apps that use them, then reset again.";

export function registeredProxies(): RunningProxy[] {
  let names: string[];
  try {
    names = fs.readdirSync(directory());
  } catch {
    return [];
  }
  return names.filter((name) => /^\d+\.json$/.test(name)).flatMap((name) => {
    const file = path.join(directory(), name);
    try {
      const entry = JSON.parse(fs.readFileSync(file, "utf8")) as RunningProxy;
      if (isRunning(entry.pid)) {
        const complete = [entry.serverId, entry.killSwitchFile, entry.operatorFile].every((v) => typeof v === "string");
        return complete ? [entry] : [];
      }
      fs.rmSync(file, { force: true });
    } catch {
      // Half written, or already gone
    }
    return [];
  });
}

export interface ProcessSeen {
  pid: number;
  command: string;
  /** The value of --config, if it is a full path. */
  configPath?: string;
}

/** Every proxy of this user in the list of processes, whatever its version. Null if there is no such list. */
export function proxiesInProcessList(): ProcessSeen[] | null {
  let text: string;
  try {
    text = execFileSync("ps", ["xww", "-o", "pid=,args="], {
      encoding: "utf8", maxBuffer: 64 * 1024 * 1024, timeout: 5000, stdio: ["ignore", "pipe", "ignore"],
    });
  } catch {
    return null;
  }
  return text.split("\n").flatMap((line) => {
    const [, pid, command] = /^\s*(\d+)\s+(.*)$/.exec(line) ?? [];
    // `npx` and a shell keep running as the parent of the proxy they started. Only the proxy itself counts.
    if (!command || Number(pid) === process.pid || /^(\S*\/)?(npm|npx|sh|bash|zsh|dash|env)\s/.test(command)) return [];
    if (!/(^|\/)node\d*\s.*(haltwing|\/cli\.js)\S*\s+(wrap|mcp-http|llm-proxy)(\s|$)/.test(command)) return [];
    const own = command.split(" -- ")[0];
    const configPath = /\s--config\s+(\/.+?)(?=\s--\w|$)/.exec(own)?.[1];
    return [{ pid: Number(pid), command: own, configPath }];
  });
}
