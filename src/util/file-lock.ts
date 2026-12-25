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
  const started = performance.now();
  let mine: number;
  for (;;) {
    try {
      const fd = fs.openSync(lock, "wx");
      mine = fs.fstatSync(fd).ino;
      fs.closeSync(fd);
      break;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
    }
    const held = fs.statSync(lock, { throwIfNoEntry: false });
    // A date in the future means the clock was set back since, so that lock is old too.
    if (held && Math.abs(Date.now() - held.mtimeMs) > STALE_MS) {
      takeOver(lock, held.ino);
      continue;
    }
    if (performance.now() - started > GIVE_UP_MS) throw new Error(`Could not lock ${target}`);
    Atomics.wait(sleeper, 0, 0, 2);
  }
  try {
    return fn();
  } finally {
    // After a long pause, such as sleep, the lock may belong to someone else by now.
    if (fs.statSync(lock, { throwIfNoEntry: false })?.ino === mine) fs.rmSync(lock, { force: true });
  }
}

/** Removes a dead owner's lock. If another process got there first, its fresh lock is put back. */
function takeOver(lock: string, staleIno: number): void {
  const aside = `${lock}.${process.pid}`;
  try {
    fs.renameSync(lock, aside);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return;
    throw err;
  }
  if (fs.statSync(aside).ino !== staleIno) {
    try {
      fs.linkSync(aside, lock);
    } catch {
      // Someone has locked it in the meantime.
    }
  }
  fs.rmSync(aside, { force: true });
}
