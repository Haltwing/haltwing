/**
 * Reads the TOML that Codex keeps its settings in, and remembers where each value is. So `setup` can change
 * a server's command and leave every other character, comments included, as it was. Throws on what it doesn't know.
 */

export type TomlTable = { [key: string]: unknown };

/** Where a value is in the text, and what comes before a new key next to it. */
export interface Place {
  start: number;
  end: number;
  /** What a new key next to it has to start with: its indent, and `a.b.` if this one has that too. */
  prefix: string;
  /** In `{ … }`, where a comma and not a new line comes in between. */
  inline: boolean;
}

export interface TomlDoc {
  root: TomlTable;
  /** The place of each value that was written as `key = value`, by its path. */
  places: Map<string, Place>;
}

export const placeKey = (...path: string[]) => JSON.stringify(path);

const ESCAPES: Record<string, string> = { b: "\b", t: "\t", n: "\n", f: "\f", r: "\r", e: "\x1b", '"': '"', "\\": "\\" };

const isTable = (v: unknown): v is TomlTable => typeof v === "object" && v !== null && !Array.isArray(v) && !(v instanceof Other);

/** A number, date or anything else that `setup` has no use for. */
class Other {
  constructor(public readonly text: string) {}
}

export function parseToml(text: string): TomlDoc {
  /** Without a prototype, so that no name in the file means anything to JavaScript. */
  const table = () => Object.create(null) as TomlTable;
  const root = table();
  const places = new Map<string, Place>();
  let at = text.startsWith("\uFEFF") ? 1 : 0;

  const fail = (what: string): never => {
    throw new Error(`line ${text.slice(0, at).split("\n").length}: ${what}`);
  };
  const spaces = () => {
    while (text[at] === " " || text[at] === "\t") at++;
  };
  const comment = () => {
    if (text[at] === "#") while (at < text.length && text[at] !== "\n") at++;
  };
  /** Spaces, empty lines and comments. */
  const gap = () => {
    for (let from = -1; from !== at; ) {
      from = at;
      while (at < text.length && /[ \t\r\n]/.test(text[at])) at++;
      comment();
    }
  };
  const lineEnd = () => {
    spaces();
    comment();
    if (text.startsWith("\r\n", at)) at += 2;
    else if (text[at] === "\n") at++;
    else if (at < text.length) fail("something is left over at the end of the line");
  };

  const escaped = (): string => {
    const c = text[++at];
    at++;
    if (Object.hasOwn(ESCAPES, c ?? "")) return ESCAPES[c];
    const length = { x: 2, u: 4, U: 8 }[c];
    const digits = length ? text.slice(at, at + length) : "";
    if (!length || digits.length < length || !/^[0-9a-f]+$/i.test(digits)) return fail("a \\ is followed by something unknown");
    at += length;
    const code = parseInt(digits, 16);
    return code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff) ? fail("that isn't a character") : String.fromCodePoint(code);
  };
  const string = (allowLong: boolean): string => {
    const quote = text[at];
    const long = quote.repeat(3);
    let out = "";
    if (text.startsWith(long, at)) {
      if (!allowLong) return fail("a name can't have three quotes");
      at += 3;
      if (text.startsWith("\r\n", at)) at += 2;
      else if (text[at] === "\n") at++;
      for (;;) {
        if (at >= text.length) return fail("a text has no end");
        if (text.startsWith(long, at)) {
          at += 3;
          // Up to two quotes may stand right before the closing ones.
          for (let i = 0; i < 2 && text[at] === quote; i++, at++) out += quote;
          return out;
        }
        if (quote === '"' && text[at] === "\\") {
          const fold = /^\\[ \t]*\r?\n[ \t\r\n]*/.exec(text.slice(at));
          if (fold) at += fold[0].length;
          else out += escaped();
        } else out += text[at++];
      }
    }
    at++;
    for (;;) {
      if (at >= text.length || text[at] === "\n") return fail("a text has no end");
      if (text[at] === quote) {
        at++;
        return out;
      }
      if (quote === '"' && text[at] === "\\") out += escaped();
      else out += text[at++];
    }
  };
  const name = (): string => {
    if (text[at] === '"' || text[at] === "'") return string(false);
    const word = /^[A-Za-z0-9_-]+/.exec(text.slice(at, at + 500))?.[0];
    if (!word) return fail("a name is missing");
    at += word.length;
    return word;
  };
  const path = (): string[] => {
    const parts: string[] = [];
    for (;;) {
      spaces();
      parts.push(name());
      spaces();
      if (text[at] !== ".") return parts;
      at++;
    }
  };

  const inside = (from: TomlTable, parts: string[]): TomlTable => {
    let here = from;
    for (const part of parts) {
      here[part] ??= table();
      const value = here[part];
      const last: unknown = Array.isArray(value) ? value.at(-1) : value;
      if (!isTable(last)) return fail(`"${part}" is there twice`);
      here = last;
    }
    return here;
  };

  const pair = (into: TomlTable, where: string[] | null, inline: boolean) => {
    const from = at;
    const parts = path();
    const prefix = text.slice(from, at).trimEnd();
    if (text[at] !== "=") fail("a = is missing");
    at++;
    spaces();
    const start = at;
    const full = where && [...where, ...parts];
    const read = value(full);
    const owner = inside(into, parts.slice(0, -1));
    const last = parts.at(-1)!;
    if (Object.hasOwn(owner, last)) fail(`"${last}" is there twice`);
    owner[last] = read;
    if (!full) return;
    // `a.b.command = …` needs `a.b.` in front of a new key as well.
    const before = parts.length > 1 ? prefix.slice(0, prefix.lastIndexOf(".") + 1) : "";
    const indent = /[ \t]*$/.exec(text.slice(0, from))![0];
    places.set(placeKey(...full), { start, end: at, prefix: inline ? before : indent + before, inline });
  };

  const value = (where: string[] | null): unknown => {
    const c = text[at];
    if (c === '"' || c === "'") return string(true);
    if (c === "[") {
      at++;
      const list: unknown[] = [];
      for (;;) {
        gap();
        if (text[at] === "]") break;
        list.push(value(null));
        gap();
        if (text[at] === ",") at++;
        else if (text[at] !== "]") return fail("a list has no end");
      }
      at++;
      return list;
    }
    if (c === "{") {
      at++;
      const out = table();
      for (;;) {
        gap();
        if (text[at] === "}") break;
        pair(out, where, true);
        gap();
        if (text[at] === ",") at++;
        else if (text[at] !== "}") return fail("a { has no }");
      }
      at++;
      return out;
    }
    const word = /^[^\s,#\]}]+( \d\d:[^\s,#\]}]+)?/.exec(text.slice(at, at + 500))?.[0];
    if (!word) return fail("a value is missing");
    at += word.length;
    if (word === "true" || word === "false") return word === "true";
    if (/^[+-]?\d[\d_]*(\.[\d_]+)?(e[+-]?\d+)?$/i.test(word)) return Number(word.replace(/_/g, ""));
    if (/^([+-]?(inf|nan)|0[xob][\da-f_]+|\d[\d_.:TZtz+ -]*)$/i.test(word)) return new Other(word);
    // Not shown, because it could be a key that someone forgot to put in quotes.
    return fail("there is something that isn't a value");
  };

  let here = root;
  let where: string[] | null = [];
  const opened = new Set<string>();
  for (;;) {
    gap();
    if (at >= text.length) return { root, places };
    if (text[at] !== "[") {
      pair(here, where, false);
      lineEnd();
      continue;
    }
    const many = text.startsWith("[[", at);
    at += many ? 2 : 1;
    const parts = path();
    if (!text.startsWith(many ? "]]" : "]", at)) fail("a [ has no ]");
    at += many ? 2 : 1;
    lineEnd();
    const owner = inside(root, parts.slice(0, -1));
    const last = parts.at(-1)!;
    if (many) {
      const list = (owner[last] ??= []);
      if (!Array.isArray(list)) fail(`"${last}" is there twice`);
      (list as unknown[]).push((here = table()));
      // Several share one path.
      where = null;
    } else {
      if (opened.has(placeKey(...parts))) fail(`[${parts.join(".")}] is there twice`);
      opened.add(placeKey(...parts));
      here = inside(owner, [last]);
      where = parts;
    }
  }
}

/** A text as TOML. JSON's escapes are all known to TOML, apart from the one character JSON leaves alone. */
export const tomlString = (text: string) => JSON.stringify(text).replace(/\x7f/g, "\\u007F");
export const tomlList = (words: string[]) => `[${words.map(tomlString).join(", ")}]`;

/** What goes in for one key. Null takes it out again, if `setTomlKeys` put it there. */
export type TomlEdit = { path: string[]; key: string; raw: string | null };

/** Writes values into the text. A key that isn't there yet goes on a line of its own after the last of `after` that is there. */
export function setTomlKeys(text: string, doc: TomlDoc, edits: TomlEdit[], after: string[]): string {
  const newline = text.includes("\r\n") ? "\r\n" : "\n";
  const changes: Array<{ start: number; end: number; put: string }> = [];
  for (const { path, key, raw } of edits) {
    const place = doc.places.get(placeKey(...path, key));
    if (place && raw !== null) changes.push({ start: place.start, end: place.end, put: raw });
    else if (place) {
      const lead = `${place.inline ? ", " : newline}${place.prefix}${key} = `;
      const start = place.start - lead.length;
      const ownLine = place.inline || place.end === text.length || text.startsWith(newline, place.end);
      if (ownLine && start >= 0 && text.startsWith(lead, start)) changes.push({ start, end: place.end, put: "" });
    } else if (raw !== null) {
      const beside = after.map((k) => doc.places.get(placeKey(...path, k))).findLast((p) => p !== undefined);
      if (!beside) throw new Error(`Found no place for ${key} in ${path.join(".")}`);
      // Behind a comment that belongs to the line.
      const lineEnd = beside.inline ? beside.end : beside.end + /^[^\r\n]*/.exec(text.slice(beside.end))![0].length;
      changes.push({ start: lineEnd, end: lineEnd, put: `${beside.inline ? ", " : newline}${beside.prefix}${key} = ${raw}` });
    }
  }
  let out = text;
  // From the back, so that the places before stay right. What goes in at one spot keeps its order.
  for (const { start, end, put } of changes.map((c, i) => ({ ...c, i })).sort((a, b) => b.start - a.start || b.i - a.i)) out = out.slice(0, start) + put + out.slice(end);
  return out;
}
