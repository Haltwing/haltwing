import fs from "node:fs";

const STALE_MS = 2000;
const GIVE_UP_MS = 6000;
const sleeper = new Int32Array(new SharedArrayBuffer(4));

/**
 * Runs `fn` while holding `<target>.lock`, so proxies sharing a config can't interleave
 * writes. The guarded sections take well under a millisecond, so an old lock file means
 * its owner died and it is taken over.
 */
export function withFileLock<T>(target: string, fn: () => T): T {
  const lock = `${target}.lock`;
  const started = Date.now();
  for (;;) {
    try {
      fs.closeSync(fs.openSync(lock, "wx"));
      break;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
    }
    const heldSince = fs.statSync(lock, { throwIfNoEntry: false })?.mtimeMs;
    if (heldSince !== undefined && Date.now() - heldSince > STALE_MS) {
      fs.rmSync(lock, { force: true });
      continue;
    }
    if (Date.now() - started > GIVE_UP_MS) throw new Error(`Could not lock ${target}`);
    Atomics.wait(sleeper, 0, 0, 2);
  }
  try {
    return fn();
  } finally {
    fs.rmSync(lock, { force: true });
  }
}
