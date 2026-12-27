import fs from "node:fs";
import path from "node:path";
import { ruleLines } from "./check.js";
import { foldersUpToRoot, isOwnFolder, readOrdinary, readTeamFile, shown, TEAM_DIR, TEAM_FILE, TEAM_LOCK } from "./file.js";
import { showCommand } from "./init.js";
import { LOCK_BYTES, parseLock, sameText } from "./pins.js";
import { planProject } from "./project.js";

const plain = (text: string, max = 80) => shown(text, max).slice(1, -1);

/**
 * Says what a repository adds, before anything is set up for it. Only reads: whoever cloned a repository has not
 * agreed to run anything of it. Null if it shares nothing.
 */
export function describeClone(from: string, version: string): { root: string; name: string } | null {
  const dirs = foldersUpToRoot(fs.realpathSync(from)).filter((dir) => !isOwnFolder(dir));
  const sharing = dirs.filter((dir) => [TEAM_FILE, TEAM_LOCK].some((file) => fs.lstatSync(path.join(dir, file), { throwIfNoEntry: false })));
  if (sharing.length === 0) return null;
  const root = dirs.at(-1)!;
  const name = plain(path.basename(root) || root, 60);
  const say = (line = "") => console.log(line);

  say(`The project ${name} shares Haltwing rules (${TEAM_DIR}). They were written by the people of that project, not by Haltwing.`);
  say("They can only make Haltwing stricter, and only in this project. Your own rules, passcode and settings stay as they are.");
  for (const dir of sharing) {
    const file = path.join(dir, TEAM_FILE);
    const read = readTeamFile(file);
    if (!read) continue;
    say(`\nRules in ${plain(path.relative(root, file), 200)}`);
    if (read.team) {
      const lines = ruleLines(read.team, true);
      lines.forEach((line) => say(line));
      if (lines.length === 0) say("  none");
    } else {
      say(`  MISTAKE: ${read.problems.join(" ")}`);
      say("  Until the project fixes this, Haltwing refuses every tool call in it.");
    }
  }
  if (!sharing.includes(root)) return { root, name };

  const read = readOrdinary(path.join(root, TEAM_LOCK), LOCK_BYTES);
  const { lock, problems } = !read ? { problems: ["It isn't there."] } : "problem" in read ? { problems: [read.problem] } : parseLock(read.text);
  if (!lock) say(`\nMISTAKE in ${TEAM_LOCK}: ${problems.join(" ")} The servers of this project stay closed until it is fixed.`);
  let open = 0;
  let count = 0;
  for (const { relative, target, servers, error } of planProject(root, version)) {
    say(`\nMCP servers in ${relative} (${target.client})`);
    if (error) say(`  can't be read: ${error}`);
    for (const { name: server, state, id, command, problem } of servers) {
      count++;
      const pin = id === undefined ? undefined : lock?.get(id);
      const agreed = !pin || !sameText(pin.command, command!) ? "its tools are not agreed on yet, so it stays closed" : pin.tools ? `${pin.tools.size} ${pin.tools.size === 1 ? "tool" : "tools"} agreed on` : "tools differ per person, so only your own pins count";
      const covered = state === "ready" || state === "update";
      if (!covered) open++;
      say(`  ${plain(server)}${command ? `: ${showCommand(command)}` : ""}`);
      say(covered ? `    behind Haltwing, ${agreed}` : `    NOT behind Haltwing${problem ? `: ${problem}` : state === "remote" ? ": a remote server" : ""}. Nothing here checks its calls`);
    }
  }
  if (count > 0) say("\nSetup starts none of these. Your AI app does, and those commands can do anything you can. Say yes to them only if you trust this project.");
  if (open > 0) say(`${open === 1 ? "1 server is" : `${open} servers are`} NOT behind Haltwing. Ask whoever looks after the project to run: npx haltwing team init`);
  if (fs.lstatSync(path.join(root, "haltwing.config.json"), { throwIfNoEntry: false })) {
    say("\nCareful: there is a haltwing.config.json in the project too. Haltwing commands that you type in that folder use it instead of your own settings, so type them in another folder.");
  }
  return { root, name };
}
