/**
 * Finds a key that appears twice in one object. JSON parsers disagree on which one counts, so a
 * message like that could mean one thing to the shields and another to the server.
 * `raw` must already have been accepted by JSON.parse.
 */
export function duplicateKey(raw: string): string | null {
  const scopes: Array<Set<string> | null> = [];
  let expectKey = false;
  for (let i = 0; i < raw.length; i++) {
    switch (raw[i]) {
      case "{":
        scopes.push(new Set());
        expectKey = true;
        break;
      case "[":
        scopes.push(null);
        expectKey = false;
        break;
      case "}":
      case "]":
        scopes.pop();
        expectKey = false;
        break;
      case ",":
        expectKey = Boolean(scopes.at(-1));
        break;
      case '"': {
        const end = closingQuote(raw, i);
        if (expectKey) {
          const key = JSON.parse(raw.slice(i, end + 1)) as string;
          const keys = scopes.at(-1)!;
          if (keys.has(key)) return key;
          keys.add(key);
          expectKey = false;
        }
        i = end;
      }
    }
  }
  return null;
}

function closingQuote(raw: string, open: number): number {
  let end = open;
  for (;;) {
    end = raw.indexOf('"', end + 1);
    let slashes = 0;
    while (raw[end - 1 - slashes] === "\\") slashes++;
    if (slashes % 2 === 0) return end;
  }
}

/** A key that only some parsers, such as Go's, would read as one of `names`. */
export function lookalikeKey(object: object, names: string[]): string | undefined {
  return Object.keys(object).find((k) => !names.includes(k) && names.includes(k.normalize("NFKC").toLowerCase()));
}

/** Every string inside a value, at any depth. Doesn't recurse, so depth can't overflow the stack. */
export function stringsIn(value: unknown): string[] {
  const found: string[] = [];
  const todo: unknown[] = [value];
  while (todo.length > 0) {
    const next = todo.pop();
    if (typeof next === "string") found.push(next);
    else if (typeof next === "object" && next !== null) {
      for (const child of Object.values(next).reverse()) todo.push(child);
    }
  }
  return found;
}
