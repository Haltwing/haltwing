import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { isRunning } from "../util/process.js";
import { haltwingHome, rawPublicKey, verifySignature, type Clearance, type OperatorGate } from "./operator.js";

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
  /** When it registered. */
  since?: number;
  /** Where its console is, if it has one. */
  url?: string;
  /** Set if it takes a finger for a reset. What it signs after one, the proxies that started later believe. */
  proxyKey?: string;
}

const directory = () => path.join(haltwingHome(), "running");

let registered: { file: string; entry: RunningProxy } | undefined;

/** Only this process can sign with it. It is never written down. */
const own = crypto.generateKeyPairSync("ed25519").privateKey;
const ownKey = rawPublicKey(own);
/** The proxies that were there when this one started. One that turns up later could be anything. */
const trusted = new Set([ownKey]);
const STARTING_MS = 2000;
/** It looks at least once this long after it started. */
const LOOK_MS = 1000;

/** Several proxies start at once, so for a moment this looks again. */
function noteElders(): void {
  if (!registered || Math.abs(Date.now() - registered.entry.since!) > STARTING_MS) return;
  for (const { proxyKey } of registeredProxies()) if (typeof proxyKey === "string") trusted.add(proxyKey);
}

export const signAsProxy = (message: string): Pick<Clearance, "proxyKey" | "signature"> =>
  ({ proxyKey: ownKey, signature: crypto.sign(null, Buffer.from(message, "utf8"), own).toString("base64") });

export const signedByTrustedProxy = (message: string, { proxyKey, signature }: Partial<Clearance>) =>
  typeof proxyKey === "string" && typeof signature === "string" && trusted.has(proxyKey) && verifySignature(proxyKey, message, signature);

/** Lets `haltwing kill` know that this process watches the file above. Older versions don't. */
export function registerRunning(proxy: Pick<RunningProxy, "serverId" | "killSwitchFile" | "operatorFile"> & { touchId?: boolean }): void {
  const file = path.join(directory(), `${process.pid}.json`);
  const entry: RunningProxy = {
    pid: process.pid,
    serverId: proxy.serverId,
    killSwitchFile: path.resolve(proxy.killSwitchFile),
    operatorFile: path.resolve(proxy.operatorFile),
    since: Date.now(),
    ...(proxy.touchId && { proxyKey: ownKey }),
  };
  try {
    fs.mkdirSync(directory(), { recursive: true, mode: 0o700 });
    fs.writeFileSync(file, JSON.stringify(entry), { mode: 0o600 });
  } catch {
    return; // `haltwing kill` then says that it can't tell about this one.
  }
  registered = { file, entry };
  noteElders();
  process.on("exit", () => fs.rmSync(file, { force: true }));
}

function note(more: Partial<RunningProxy>): void {
  if (!registered) return;
  Object.assign(registered.entry, more);
  try {
    // Others read it at any time, and one that is half there would look like no proxy.
    const tmp = `${registered.file}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(registered.entry), { mode: 0o600 });
    fs.renameSync(tmp, registered.file);
  } catch {
    // Only makes a message less exact, or a reset by finger go through another proxy.
  }
}

/** Looks around every second. Lets `haltwing reset` know which passcode this process expects. */
export function noteOperatorKey(key: string | undefined): void {
  noteElders();
  if (key && registered?.entry.operatorKey !== key) note({ operatorKey: key });
}

export const noteUrl = (url: string) => note({ url });

/**
 * Which proxy has to ask for the finger, so that the most others believe it: the oldest that can. `deaf` are the ones
 * that won't, because they are older still, run an older version, or have Touch ID switched off.
 */
export function proxyToAsk(): { asks: RunningProxy | null; deaf: RunningProxy[] } {
  const byAge = registeredProxies().sort((a, b) => (a.since ?? 0) - (b.since ?? 0) || a.pid - b.pid);
  const at = byAge.findIndex((r) => r.proxyKey && r.url && LOCAL_URL.test(r.url));
  const asks = byAge[at] ?? null;
  const knowsIt = (r: RunningProxy, i: number) => asks !== null && r.proxyKey !== undefined && (i >= at || asks.since! - r.since! < LOOK_MS);
  return { asks, deaf: byAge.filter((r, i) => !knowsIt(r, i)) };
}

const LOCAL_URL = /^http:\/\/127\.0\.0\.1:\d{1,5}$/;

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
