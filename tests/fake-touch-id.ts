// Stands in for the popup app that `haltwing setup` makes, so that no test ever opens a real popup.
import fs from "node:fs";
import path from "node:path";
import type { TestContext } from "node:test";
import { haltwingHome } from "../src/shields/operator.js";
import { appBinary, touchIdApp, touchIdFolder } from "../src/shields/touch-id-app.js";

export const says = (answer: string, more = {}) => `echo '${JSON.stringify({ answer, ...more })}'`;

/** `script` runs each time a popup would open. $N is which one it is, and $DIR a folder it can use. */
export function fakeTouchId(t: TestContext, script: string, { check = says("available"), home = haltwingHome() } = {}) {
  const dir = touchIdFolder(home);
  fs.rmSync(dir, { recursive: true, force: true });
  const binary = appBinary(touchIdApp(home));
  const write = (body: string) => {
    fs.mkdirSync(path.dirname(binary), { recursive: true });
    const tmp = `${binary}.tmp`;
    fs.writeFileSync(tmp, `#!/bin/bash
DIR="${dir}"
if [ -n "$HW_CHECK" ]; then ${check}; exit 0; fi
echo x >> "$DIR/opened"; N=$(($(wc -l < "$DIR/opened"))); echo "$HW_REASON|$HW_PASSWORD_TOO" >> "$DIR/asked"
if [ -e "$DIR/showing" ]; then echo two >> "$DIR/two-at-once"; fi
touch "$DIR/showing"; trap 'rm -f "$DIR/showing"' EXIT
${body}
`, { mode: 0o755 });
    fs.renameSync(tmp, binary);
  };
  write(script);
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const read = (name: string) => { try { return fs.readFileSync(path.join(dir, name), "utf8"); } catch { return ""; } };
  return {
    dir, write,
    opened: () => read("opened").length / 2,
    asked: () => read("asked"),
    twoAtOnce: () => read("two-at-once") !== "",
    /** As if the last minute had been a quiet one. */
    quiet: () => fs.rmSync(path.join(dir, "turns.json"), { force: true }),
  };
}
