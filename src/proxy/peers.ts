import fs from "node:fs";
import path from "node:path";
import type { HaltwingConfig } from "../types.js";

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

  /** Asks every other proxy at once. Ones that have exited are dropped from the list. */
  public async ask(pathname: string, init: RequestInit = {}): Promise<Array<{ peer: Peer; status: number; body: unknown }>> {
    const replies = await Promise.all(
      this.list().map(async ({ file, ...peer }) => {
        try {
          const res = await fetch(peer.url + pathname, {
            ...init,
            headers: { "content-type": "application/json", ...(init.headers as Record<string, string>), [PEER_HEADER]: "1" },
            signal: AbortSignal.timeout(1000),
          });
          return { peer, status: res.status, body: (await res.json()) as unknown };
        } catch {
          if (!isRunning(peer.pid)) fs.rmSync(file, { force: true });
          return null;
        }
      }),
    );
    return replies.filter((r) => r !== null);
  }
}

function isRunning(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "EPERM";
  }
}
