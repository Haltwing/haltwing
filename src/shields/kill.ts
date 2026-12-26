import fs from "node:fs";
import path from "node:path";
import { loadConfig } from "../config.js";
import { readKillFile, writeKillFile, type CircuitBreakerShield } from "./circuit-breaker.js";
import { proxiesInProcessList, registeredProxies, setupKillFile, userKillFile, type ProcessSeen, type RunningProxy } from "./running.js";

export interface KillReport {
  /** Proxies that watch the file of this user, and so stop. */
  stopped: RunningProxy[];
  /** Older ones, whose kill switch file can't be told from the outside. */
  unsure: ProcessSeen[];
  /** Files that couldn't be written, each with the reason. */
  failed: string[];
  /** Whether the list of processes could be read. Without it, `unsure` is empty. */
  sawProcesses: boolean;
}

/** Stops every proxy of this user. `own` are kill switch files to write whether or not a proxy is seen. */
export function killEverywhere(reason: string, own: string[] = []): KillReport {
  const kill = { at: Date.now(), reason };
  // Versions before 0.2.1 only watch the file in their own config, which mostly is the one from `setup`.
  const files = new Set([...own.filter(Boolean).map((file) => path.resolve(file)), setupKillFile()]);
  const stopped = registeredProxies();
  const seen = proxiesInProcessList();
  const unsure: ProcessSeen[] = [];
  for (const proxy of (seen ?? []).filter((p) => p.pid !== process.pid && !stopped.some((r) => r.pid === p.pid))) {
    try {
      const { killSwitchFile } = loadConfig(proxy.configPath, { validate: false });
      if (!proxy.configPath || !path.isAbsolute(killSwitchFile)) throw new Error("Only the proxy knows which folder it runs in");
      files.add(path.resolve(killSwitchFile));
    } catch {
      unsure.push(proxy);
    }
  }

  const everyone = userKillFile();
  // An earlier kill may have stopped others. A reset finds them only through this list.
  for (const file of readKillFile(everyone)?.also ?? []) if (fs.existsSync(file)) files.add(file);
  files.delete(everyone);
  const failed: string[] = [];
  const write = (file: string, also?: string[]) => {
    try {
      writeKillFile(file, kill, also);
    } catch (err) {
      failed.push(`${file} (${err instanceof Error ? err.message : String(err)})`);
    }
  };
  write(everyone, [...files]);
  for (const file of files) write(file);
  return { stopped, unsure, failed, sawProcesses: seen !== null };
}

let problem: string | null = null;

/** What the last kill by a person here could not stop, for the console. */
export const killProblem = () => problem;

/** For a kill from the console, a card or a chat. Whatever goes wrong with the others, this proxy stops. */
export function killByPerson(circuit: CircuitBreakerShield, reason: string): void {
  circuit.engageKillSwitch(reason);
  try {
    const { failed, unsure } = killEverywhere(reason, [circuit.file]);
    problem = [
      ...(failed.length > 0 ? [`Other proxies were NOT stopped, because this can't be written: ${failed.join(", ")}.`] : []),
      ...(unsure.length > 0 ? [`May still run, because it is an older version: ${unsure.map((p) => `process ${p.pid}`).join(", ")}.`] : []),
    ].join(" ") || null;
  } catch (err) {
    problem = `Other proxies may NOT have been stopped: ${err instanceof Error ? err.message : String(err)}.`;
  }
  if (problem) process.stderr.write(`[haltwing] ${problem} Quit the apps that use them\n`);
  // Proxies look once a second, so one that is idle never sees a file that is gone before that.
  const everyone = userKillFile();
  setTimeout(() => {
    if (problem || fs.existsSync(everyone) || !circuit.isKillSwitchEngaged()) return;
    problem = "Something removed the kill switch file at once, so other proxies may still run.";
    process.stderr.write(`[haltwing] ${problem} Quit the apps that use them\n`);
  }, 1500).unref();
}
