import fs from "node:fs";
import path from "node:path";
import type { HaltwingConfig } from "../types.js";
import { isRunning } from "../util/process.js";

/**
 * Proxies that share an audit log find each other here, so any one Airlock can show and settle
 * the calls held by all of them. Entries are hints: a peer can't approve anything by itself.
 */
export interface Peer {
  pid: number;
  url: string;
  serverId: string;
}

export const PEER_HEADER = "x-haltwing-peer";
/** When an approval sent on to another proxy stops being valid, in milliseconds since 1970. */
export const DEADLINE_HEADER = "x-haltwing-before";
/** Stands in for the status of a proxy that is there but doesn't answer, because it hangs or is paused. */
export const NO_REPLY = 0;
const DECIDE_WITHIN_MS = 1000;

export interface PeerReply {
  peer: Peer;
  status: number;
  body: unknown;
}
const LOCAL_URL = /^http:\/\/127\.0\.0\.1:\d{1,5}$/;

export const peerDirectory = (config: Pick<HaltwingConfig, "auditLogPath">) =>
  path.join(path.dirname(path.resolve(config.auditLogPath)), ".haltwing", "proxies");

export class PeerRegistry {
  private entry?: string;
  private self = "";

  constructor(private readonly dir: string) {}

  public join(url: string, serverId: string): void {
    this.self = url;
    try {
      fs.mkdirSync(this.dir, { recursive: true, mode: 0o700 });
      this.entry = path.join(this.dir, `${new URL(url).port}.json`);
      const peer: Peer = { pid: process.pid, url, serverId };
      fs.writeFileSync(this.entry, JSON.stringify(peer), { mode: 0o600 });
    } catch {
      this.entry = undefined; // Read-only folder: this proxy still works, just on its own.
    }
  }

  public leave(): void {
    if (this.entry) fs.rmSync(this.entry, { force: true });
    this.entry = undefined;
  }

  private list(): Array<Peer & { file: string }> {
    let names: string[];
    try {
      names = fs.readdirSync(this.dir);
    } catch {
      return [];
    }
    return names.filter((n) => n.endsWith(".json")).slice(0, 64).flatMap((name) => {
      const file = path.join(this.dir, name);
      try {
        const peer = JSON.parse(fs.readFileSync(file, "utf8")) as Peer;
        if (!LOCAL_URL.test(peer.url) || peer.url === this.self) return [];
        return [{ ...peer, file }];
      } catch {
        return [];
      }
    });
  }

  /**
   * Passes a decision on. A proxy that hangs may read it much later, when the person was told that
   * it failed, so it has a deadline. The answer gets longer than that, so a decision in time is heard of.
   */
  public decide(pathname: string, init: RequestInit): Promise<PeerReply[]> {
    const headers = { ...(init.headers as Record<string, string>), [DEADLINE_HEADER]: String(Date.now() + DECIDE_WITHIN_MS) };
    return this.ask(pathname, { ...init, headers }, 2.5 * DECIDE_WITHIN_MS);
  }

  /** Asks every other proxy at once. Ones that have exited are dropped from the list. */
  public async ask(pathname: string, init: RequestInit = {}, timeoutMs = 1000): Promise<PeerReply[]> {
    const replies = await Promise.all(
      this.list().map(async ({ file, ...peer }) => {
        try {
          const res = await fetch(peer.url + pathname, {
            ...init,
            headers: { "content-type": "application/json", ...(init.headers as Record<string, string>), [PEER_HEADER]: "1" },
            signal: AbortSignal.timeout(timeoutMs),
          });
          return { peer, status: res.status, body: (await res.json()) as unknown };
        } catch (err) {
          if (!isRunning(peer.pid)) fs.rmSync(file, { force: true });
          else if ((err as Error).name === "TimeoutError") return { peer, status: NO_REPLY, body: null };
          return null;
        }
      }),
    );
    return replies.filter((r) => r !== null);
  }
}
