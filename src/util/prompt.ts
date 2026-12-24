import readline from "node:readline";
import { Writable } from "node:stream";

export const isInteractive = () => Boolean(process.stdin.isTTY && process.stderr.isTTY);

/** Asks on stderr, so stdout stays clean for whatever the command prints. */
export async function ask(question: string, { hidden = false } = {}): Promise<string> {
  let muted = false;
  const output = new Writable({
    write(chunk, _encoding, done) {
      if (!muted) process.stderr.write(chunk as Buffer);
      done();
    },
  });
  const rl = readline.createInterface({ input: process.stdin, output, terminal: isInteractive() });
  try {
    return await new Promise<string>((resolve, reject) => {
      rl.once("close", () => reject(new Error("Cancelled.")));
      rl.question(question, resolve);
      muted = hidden;
    });
  } finally {
    rl.removeAllListeners("close");
    rl.close();
    // A closed interface still hears the keyboard, and would show what is typed into the next question.
    muted = true;
    if (hidden) process.stderr.write("\n");
  }
}
