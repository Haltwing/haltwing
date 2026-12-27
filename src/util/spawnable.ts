import fs from "node:fs";
import path from "node:path";

const RUNS_IN_NPM: Record<string, string> = { npx: "npx-cli.js", npm: "npm-cli.js" };

/**
 * What to hand to `spawn`. On Windows `npx` is a script for the command prompt, which `spawn` can't start, and going
 * through the command prompt means that text from a config is read as commands. So this starts what the script would.
 */
export function spawnable(command: string, args: string[], { platform = process.platform, node = process.execPath, env = process.env } = {}): { command: string; args: string[] } {
  if (platform !== "win32") return { command, args };
  const name = /^(?:.*[\\/])?(npx|npm)(?:\.cmd)?$/i.exec(command)?.[1].toLowerCase();
  if (name) {
    const pathOf = Object.entries(env).find(([key]) => key.toLowerCase() === "path")?.[1] ?? "";
    for (const dir of [path.dirname(node), ...pathOf.split(platform === process.platform ? path.delimiter : ";")]) {
      const script = path.join(dir, "node_modules", "npm", "bin", RUNS_IN_NPM[name]);
      if (dir && fs.existsSync(script)) return { command: node, args: [script, ...args] };
    }
  }
  if (name || /\.(cmd|bat)$/i.test(command)) {
    throw new Error(`Haltwing can't start "${command}" on Windows. Use npx from the usual Node installer, or name an .exe`);
  }
  return { command, args };
}
