// Imported first by every test file. `haltwing kill` stops every proxy of the user it runs as, and
// every proxy watches a file in the home folder, so tests get a home and a list of processes of their own.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const home = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "haltwing-test-home-")));
fs.mkdirSync(path.join(home, "bin"));
/** What `ps` prints is read from the file named in TEST_PS. Without one, nothing is running. */
fs.writeFileSync(path.join(home, "bin", "ps"), '#!/bin/sh\n[ -f "$TEST_PS" ] && cat "$TEST_PS"\nexit 0\n', { mode: 0o755 });
// `setup` asks this if there is Touch ID. With a yes it would make the real app, and held calls would open real popups.
fs.writeFileSync(path.join(home, "bin", "osascript"), "#!/bin/sh\necho false\n", { mode: 0o755 });
process.env.HOME = home;
delete process.env.HALTWING_HOME;
process.env.PATH = `${path.join(home, "bin")}${path.delimiter}${process.env.PATH}`;
process.on("exit", () => fs.rmSync(home, { recursive: true, force: true }));
