import { stringsIn } from "../util/json.js";
import type { PolicyRule } from "../types.js";
import { hideSecrets, showHidden, splitWords } from "./policy.js";

/**
 * Works out what a held call would do, in plain words, for the person who decides on it. Fixed rules, no guessing:
 * what can't be read for certain is said to be unclear. The agent writes the text that is read here, so a trick in
 * it may make a call look worse than it is, and never better.
 *
 * The website has a copy of this file, apart from the imports. apps/web/test/parity.test.ts compares them.
 */
export type HelpVerdict = "LOOKS DANGEROUS" | "CHECK FIRST" | "LOOKS ROUTINE";

export interface EarlierCall {
  tool: string;
  /** Such as "12 seconds earlier". */
  when: string;
  /** Such as "let through". */
  went: string;
}

export interface DecisionHelp {
  verdict: HelpVerdict;
  /** One sentence. Only names taken from the call are in double quotes, and they never hold one. */
  does: string;
  /** Set if the sentence above isn't all there is. */
  more?: string;
  undo: string;
  /** Goes on after "Approve only if". */
  approveIf: string;
  /** What was asked for, for "… never reached the server". */
  target: string;
  /** How often this was asked for. */
  asked: string;
  /** The calls just before this one, newest first. */
  recent: EarlierCall[];
}

export interface HeldCall {
  toolName: string;
  args: unknown;
  /** Every rule that holds or refuses the call, the deciding one first. */
  rules: Array<Pick<PolicyRule, "id" | "description">>;
  asked?: string;
  recent?: EarlierCall[];
}

interface Finding {
  danger: boolean;
  /** Between two dangers, the higher one is named. */
  rank: number;
  does: string;
  undo: string;
  approveIf: string;
  /** The short form of it, such as "DROP TABLE users". */
  label?: string;
  /** Whether it is certain that this is what runs. */
  certain?: boolean;
}

const MORE = "That isn't all of it. Read the whole call below.";
const CANT_TELL = "Haltwing can't tell.";
const ONLY_BACKUP = "No. Only a backup brings it back.";
const HAS_BACKUP = "and you have a backup.";

// ---- Names taken from the call

/**
 * A name from the call, or "" if it can't be shown without a doubt. Then the sentence goes without it, because the call
 * itself is right below. A name can't hold quotes or read like a sentence, so it can't pass for Haltwing's own words.
 */
function nameOf(raw: string | undefined): string {
  let name = showHidden(hideSecrets((raw ?? "").slice(0, 300).normalize("NFC")));
  // A Cyrillic "a" in a Latin word is there to fool someone.
  if (/\p{Script=Latin}/u.test(name)) {
    name = name.replace(/(?!\p{Script=Latin})\p{L}/gu, (c) => `\\u${c.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")}`);
  }
  if (!/^[\p{L}\p{N}_$.@+*~/\\{}:-]+( [\p{L}\p{N}_$.-]+)?$/u.test(name)) return "";
  return name.length > 60 ? `${name.slice(0, 57)}...` : name;
}

const quoted = (name: string) => `"${name}"`;

// ---- SQL

// Whatever stands there counts as the name, so that a hidden character can't make it look like a shorter one.
const ID = String.raw`(?:"[^"]{1,300}"|\x60[^\x60]{1,300}\x60|\[[^\]]{1,300}\]|[^\s;,()'"\x60.[\]]{1,300})`;
const SQL_NAME = `${ID}(?: ?\\. ?${ID}){0,3}`;
/** A list of names is read this far. */
const MANY = 30;
const SQL_NAMES = `(?:ONLY )?${SQL_NAME}(?: ?, ?(?:ONLY )?${SQL_NAME}){0,${MANY}}`;
const IF_EXISTS = "(?:IF EXISTS )?";
const START = String.raw`(?<![\p{L}\p{N}_$])`;
const sql = (pattern: string) => new RegExp(START + pattern, "giu");
const REST = "([^;]*)";

/** "public"."users" becomes public.users. */
const sqlName = (raw = "") => nameOf(raw.replace(/^ONLY /i, "").replace(/ ?\. ?/g, ".").replace(/["`[\]]/g, ""));

function sqlNames(list = ""): { first: string; others: number } {
  const [first, ...rest] = list.match(new RegExp(`(?:ONLY )?${SQL_NAME}`, "giu")) ?? [];
  return { first: sqlName(first), others: rest.length };
}

type SqlReader = (m: RegExpMatchArray) => Finding | null;

/** `the "users" table`, or `a table` if its name can't be shown. */
const the = (kind: string, name: string, whole = "") => (name ? `the ${whole}${quoted(name)} ${kind}` : `a ${whole}${kind}`);
const andOthers = (n: number, kind: string) => (n > 0 ? `, and ${n >= MANY ? "at least " : ""}${n} more ${kind}${n > 1 ? "s" : ""}` : "");
const label = (words: string, name: string) => (name ? `${words} ${name}` : words);

const SQL_READERS: Array<[RegExp, SqlReader]> = [
  [sql(`DROP (DATABASE|SCHEMA) ${IF_EXISTS}(${SQL_NAME})?`), ([, kind, raw]) => {
    const name = sqlName(raw);
    const what = kind.toLowerCase();
    return {
      danger: true, rank: what === "database" ? 100 : 95, undo: ONLY_BACKUP,
      does: `Deletes ${the(what, name, "whole ")}, with every table in it.`,
      approveIf: `you asked for this whole ${what} to be deleted, ${HAS_BACKUP}`,
      label: label(`DROP ${kind.toUpperCase()}`, name),
    };
  }],
  [sql(`DROP OWNED(?: BY)?`), () => ({
    danger: true, rank: 92, undo: ONLY_BACKUP, label: "DROP OWNED",
    does: "Deletes everything in the database that belongs to one of its users.",
    approveIf: `you asked for all of that to be deleted, ${HAS_BACKUP}`,
  })],
  [sql(`DROP (?:(?:TEMPORARY|TEMP|FOREIGN|EXTERNAL) )?TABLE ${IF_EXISTS}(${SQL_NAMES})?`), ([, raw]) => {
    const { first, others } = sqlNames(raw);
    return {
      danger: true, rank: 90, undo: ONLY_BACKUP,
      does: `Deletes ${the("table", first, "whole ")} and every row in it${andOthers(others, "table")}.`,
      approveIf: `you asked for ${others ? "these tables" : "this table"} to be deleted, ${HAS_BACKUP}`,
      label: label("DROP TABLE", first),
    };
  }],
  // Without the word TABLE, only where a statement starts. TRUNCATE(price) is a function.
  [sql(`(?:TRUNCATE TABLE |(?<=(?:^|;) ?)TRUNCATE )${IF_EXISTS}(${SQL_NAMES})`), ([, raw]) => {
    const { first, others } = sqlNames(raw);
    return {
      danger: true, rank: 85, undo: ONLY_BACKUP,
      does: `Deletes every row in ${the("table", first)}${andOthers(others, "table")}.`,
      approveIf: `you asked for ${others ? "these tables" : "this table"} to be emptied, ${HAS_BACKUP}`,
      label: label("TRUNCATE", first),
    };
  }],
  [sql(`DELETE FROM (?:ONLY )?(${SQL_NAME})${REST}`), ([, raw, rest]) => {
    const name = sqlName(raw);
    const some = /\b(WHERE|LIMIT|USING|JOIN)\b/i.test(rest) && !/^ WHERE (1 ?= ?1|TRUE) ?$/i.test(rest);
    if (some && /\b(I?LIKE|RLIKE|REGEXP|SIMILAR TO)\b| !?~/i.test(rest)) {
      return {
        danger: true, rank: 62, undo: ONLY_BACKUP, label: label("DELETE FROM", name),
        does: `Deletes every row in ${the("table", name)} that a text search finds. That can be more than you meant.`,
        approveIf: `you know which rows it finds, ${HAS_BACKUP}`,
      };
    }
    return {
      danger: true, rank: some ? 60 : 84, undo: ONLY_BACKUP, label: label("DELETE FROM", name),
      does: some ? `Deletes rows from ${the("table", name)}. Which ones depends on the call below.` : `Deletes every row in ${the("table", name)}.`,
      approveIf: some ? `you asked for these rows to be deleted, ${HAS_BACKUP}` : `you asked for this table to be emptied, ${HAS_BACKUP}`,
    };
  }],
  [sql(`ALTER TABLE ${IF_EXISTS}(?:ONLY )?(${SQL_NAME})?${REST}`), ([, raw, rest]) => {
    const name = sqlName(raw);
    const table = the("table", name);
    if (/\b(DROP|TRUNCATE) (SUB)?PARTITION\b/i.test(rest)) {
      return {
        danger: true, rank: 80, undo: ONLY_BACKUP, label: label("ALTER TABLE", name),
        does: `Deletes a part of ${table}, with every row in it.`,
        approveIf: `you asked for this part of the table to be deleted, ${HAS_BACKUP}`,
      };
    }
    const other = "(?:CONSTRAINT|DEFAULT|NOT|INDEX|KEY|PRIMARY|FOREIGN|CHECK|EXPRESSION|IDENTITY|STATISTICS)(?![\\p{L}\\p{N}_$])";
    const drop = new RegExp(`${START}DROP (?:COLUMN ${IF_EXISTS}|(?!${other}))(${ID})?`, "iu").exec(rest);
    if (drop) {
      return {
        danger: true, rank: 80, undo: ONLY_BACKUP, label: label("ALTER TABLE", name),
        does: `Deletes ${the("column", sqlName(drop[1]))} of ${table}, with everything in it.`,
        approveIf: `you asked for this column to be deleted, ${HAS_BACKUP}`,
      };
    }
    return {
      danger: false, rank: 50, undo: "Haltwing can't tell. Some changes to a table lose data.", label: label("ALTER TABLE", name),
      does: `Changes how ${table} is built.`,
      approveIf: "you asked for this change to the table.",
    };
  }],
  [sql(`DROP (USER|ROLE) ${IF_EXISTS}(${SQL_NAMES})?`), ([, kind, raw]) => {
    const { first, others } = sqlNames(raw);
    return {
      danger: true, rank: 70, label: label(`DROP ${kind.toUpperCase()}`, first),
      does: `Deletes ${the(`database ${kind.toLowerCase()}`, first)}${andOthers(others, kind.toLowerCase())}. Whatever logs in with it stops working.`,
      undo: `No. It has to be made again, with the same rights.`,
      approveIf: `you asked for this ${kind.toLowerCase()} to be deleted, and nothing uses it any more.`,
    };
  }],
  [sql(`UPDATE (?:ONLY )?(${SQL_NAME}) SET ${REST}`), ([, raw, rest]) => {
    if (/\b(WHERE|LIMIT)\b/i.test(rest)) return null;
    const name = sqlName(raw);
    return {
      danger: true, rank: 65, undo: ONLY_BACKUP, label: label("UPDATE", name),
      does: `Overwrites something in every row of ${the("table", name)}.`,
      approveIf: `you asked for every row to change, ${HAS_BACKUP}`,
    };
  }],
  [sql(`DROP (?:MATERIALIZED )?VIEW ${IF_EXISTS}(${SQL_NAMES})?`), ([, raw]) => {
    const { first, others } = sqlNames(raw);
    return {
      danger: false, rank: 45, label: label("DROP VIEW", first),
      does: `Deletes ${the("view", first)}${andOthers(others, "view")}. A view is a saved search. The tables behind it aren't in this statement.`,
      undo: "Yes, if you still have the SQL that made it.",
      approveIf: "you asked for this view to be deleted.",
    };
  }],
];

/** Splits SQL into what a database runs, and what it should only see as a quoted text or a comment. */
function readSql(text: string): { code: string; inert: string; sure: boolean } {
  let code = "";
  let inert = "";
  // Databases disagree on what these mean, so with one of them nothing in here counts as harmless.
  let sure = !/[\\#[]|\/\*[!+]|\$\w*\$|--\S/.test(text);
  for (let i = 0; i < text.length; ) {
    const two = text.slice(i, i + 2);
    const c = text[i];
    if (two === "--" || two === "/*") {
      const close = two === "--" ? text.indexOf("\n", i) : text.indexOf("*/", i + 2);
      if (two === "/*" && close < 0) sure = false;
      const end = close < 0 ? text.length : close + (two === "--" ? 1 : 2);
      const comment = text.slice(i + 2, end);
      if (comment.includes("/*")) sure = false;
      inert += `${comment.replace(/\*\/$/, "")}\n`;
      code += " ";
      i = end;
    } else if (c === "'" || c === '"' || c === "`") {
      const close = text.indexOf(c, i + 1);
      if (close < 0) sure = false;
      const end = close < 0 ? text.length : close + 1;
      // Double quotes are around names, or in some databases around texts. As a name it counts.
      if (c === "'") {
        inert += `${text.slice(i + 1, close < 0 ? end : close)}\n`;
        code += "''";
      } else code += text.slice(i, end);
      i = end;
    } else {
      code += c;
      i++;
    }
  }
  return { code: flat(code), inert: flat(inert.replace(/\n/g, " ; ")), sure };
}

const flat = (text: string) => text.replace(/\s+/g, " ").trim();

function findSql(text: string): Finding[] {
  return SQL_READERS.flatMap(([regex, read]) => [...text.matchAll(regex)].map(read)).filter((f) => f !== null);
}

const statements = (text: string) => text.split(";").filter((part) => part.trim()).length;

// What these run isn't in plain sight: a function, or a text that is run as SQL.
const HARMLESS_CALL = /\b(values|in|count|sum|min|max|avg|lower|upper|now|coalesce|and|or|where|insert into [\w."]{1,200}) ?\(/gi;
const mayRunText = (code: string) =>
  /\b(exec|execute|prepare|do|call|perform|set)\b/i.test(code) || /[\w"\]] ?\(/.test(code.replace(HARMLESS_CALL, " "));

const lowerFirst = (text: string) => text[0].toLowerCase() + text.slice(1);

/** For words that are in the call, when it isn't known if they are ever run. */
const maybe = (f: Finding, danger: boolean): Finding => ({
  ...f,
  certain: false,
  danger: danger && f.danger,
  rank: f.rank - 40,
  does: `Has "${f.label}" in it. If that runs, it ${lowerFirst(f.does)}`,
  undo: f.undo === ONLY_BACKUP ? "Haltwing can't tell if it runs. If it does, only a backup brings it back." : f.undo,
  approveIf: "you know why this is in the call.",
});

interface Field { key: string; text: string }

/** Every text in the arguments with the name it goes by. In a list, that is the name of the list. */
function fieldsOf(args: unknown): Field[] {
  const found: Field[] = [];
  const todo: Array<[string, unknown]> = [["", args]];
  while (todo.length > 0) {
    const [key, value] = todo.pop()!;
    if (typeof value === "string") found.push({ key, text: value });
    else if (typeof value === "object" && value !== null) {
      for (const [k, v] of Object.entries(value).reverse()) todo.push([Array.isArray(value) ? key : k, v]);
    }
  }
  return found;
}

const SQL_TOOL = /^(?!.*(search|docs)).*(sql|quer|exec|migrat|db|database|statement)/i;
const SQL_FIELD = /^(sql|statements?)$/i;
const QUERY_FIELD = /^(query|queries)$/i;
const SEARCHES = /(search|docs|find|list)/i;
const SQL_START = /^(DROP|TRUNCATE|DELETE|ALTER|UPDATE|SELECT|INSERT|WITH|BEGIN)\b/i;
const SQL_CLIENT = /\b(psql|mysql|mariadb|sqlite3?|sqlcmd|duckdb|clickhouse(-client)?|cockroach|usql|pgcli|mycli)\b/i;
const SHELL_TOOL = /(shell|bash|exec|command|terminal|run|cmd|script|console|process)/i;
const SHELL_FIELD = /^(cmd|commands?|script|args|argv|shell|bash|exec|run)$/i;

function explainSql(toolName: string, fields: Field[]): { findings: Finding[]; more: boolean } {
  const findings: Finding[] = [];
  let more = false;
  const readOne = ({ key, text }: Field) => {
    const { code, inert, ...read } = readSql(text);
    // Something else than SQL around it, such as a command, has quotes of its own.
    const sure = read.sure && SQL_START.test(code);
    // The text as it is, but without comments in the middle of a statement.
    const raw = flat(text.replace(/\/\*[\s\S]*?\*\//g, " "));
    const sqlField = SQL_FIELD.test(key) || (QUERY_FIELD.test(key) && !SEARCHES.test(toolName));
    const shell = SHELL_FIELD.test(key) || (SHELL_TOOL.test(toolName) && !sqlField && !SQL_TOOL.test(toolName));
    // A shell has its own quotes, so what looks like a quoted text there is the statement itself.
    const isSql = sqlField || (SQL_TOOL.test(toolName) && !shell) || (shell && SQL_CLIENT.test(text));
    const live = findSql(shell ? raw : code);
    const starts = findSql((shell ? raw : code).split(";").map((s) => s.trim()).filter((s) => SQL_START.test(s)).join(" ; "));
    for (const f of live) {
      if (isSql) findings.push({ ...f, certain: true });
      else findings.push(maybe(f, shell || starts.some((s) => s.label === f.label)));
    }
    const known = new Set(live.map((f) => f.label));
    const hidden = [...findSql(inert), ...(sure ? [] : findSql(raw))].filter((f) => !known.has(f.label));
    for (const f of hidden) findings.push(maybe(f, (isSql || shell) && (!sure || mayRunText(code))));
    if ((isSql || live.length > 0) && (statements(code) > 1 || (!sure && statements(raw) > 1))) more = true;
  };
  for (const field of fields) readOne(field);
  // A command that is split into a list only shows once it is joined.
  if (findings.length === 0 && fields.length > 1) readOne({ key: fields[0].key, text: fields.map((f) => f.text).join(" ") });
  return { findings, more };
}

const COLUMN = "[a-z_]\\w{0,99}";
const CONDITION = `${COLUMN}\\s{0,9}(?:=|<>|!=|\\s(?:NOT\\s{1,9})?I?LIKE\\s)\\s{0,9}'([^'\\\\]*)'`;
const PLAIN_SELECT = new RegExp(
  `^\\s*SELECT\\s{1,9}(?:\\*|count\\(\\*\\)|${COLUMN}(?:\\s{0,9},\\s{0,9}${COLUMN}){0,30})\\s{1,9}FROM\\s{1,9}(${COLUMN}(?:\\.${COLUMN})?)` +
  `\\s{1,9}WHERE\\s{1,9}${CONDITION}(?:\\s{1,9}(?:AND|OR)\\s{1,9}${CONDITION}){0,10}(?:\\s{1,9}ORDER\\s{1,9}BY\\s{1,9}${COLUMN}(?:\\s{1,9}(?:ASC|DESC))?)?(?:\\s{1,9}LIMIT\\s{1,9}\\d{1,9})?\\s*;?\\s*$`, "i",
);
const RUNS_ONE_QUERY = /^((run|execute|exec|read|pg|postgres|mysql|sqlite)_)?(sql|query|select)(_(db|database|sql|query))?$|^(db|database)_query$/i;
const SQL_RULES = ["block-destructive-sql", "approve-sql-truncate", "approve-sql-other", "approve-sql-wide"];

/** The one kind of held call that surely changes nothing: a plain search for a text that has risky words in it. */
function plainSearch({ toolName, args, rules }: HeldCall): Finding | null {
  if (!rules.every((rule) => SQL_RULES.includes(rule.id)) || !RUNS_ONE_QUERY.test(splitWords(toolName))) return null;
  const values = typeof args === "object" && args !== null && !Array.isArray(args) ? Object.entries(args) : [];
  const [key, text] = values[0] ?? [];
  if (values.length !== 1 || typeof text !== "string" || !(SQL_FIELD.test(key!) || QUERY_FIELD.test(key!)) || text.length > 5000 || showHidden(text) !== text) return null;
  const table = nameOf(PLAIN_SELECT.exec(text)?.[1]);
  if (!table) return null;
  return {
    danger: false, rank: 0, certain: true, label: label("SELECT FROM", table),
    does: `Only reads from the ${quoted(table)} table. The risky words are in the text it searches for.`,
    undo: "There is nothing to undo. It only reads.",
    approveIf: "you are fine with the agent seeing what it finds.",
  };
}

// ---- Commands

const bare = (token: string) => token.replace(/["'\\`(){}]/g, "").replace(/^\$(?=g?rm$|find$)/, "");
const isHome = (path: string) => /^(~|\$HOME)[/.*]*$/.test(path);
const isDisk = (path: string) => /^\/[/.*]*$/.test(path);

function explainCommands(toolName: string, fields: Field[]): Finding[] {
  const findings: Finding[] = [];
  const add = (certain: boolean, atStart: boolean, f: Finding) =>
    findings.push(certain ? { ...f, certain } : { ...maybe(f, atStart), undo: "Haltwing can't tell if it runs. If it does, only a backup brings it back." });
  const readOne = ({ key, text }: Field) => {
    const runs = SHELL_FIELD.test(key) || SHELL_TOOL.test(toolName);
    for (const command of text.split(/[;|&\n]+/)) {
      const tokens = command.trim().split(/\s+/).map(bare);
      tokens.forEach((token, i) => {
        const program = /(?:^|\/)(g?rm|find)$/.exec(token)?.[1].replace("grm", "rm");
        if (!program) return;
        const rest = tokens.slice(i + 1, i + 200);
        if (program === "rm" ? !rest.some((t) => /^-([a-z]*r|-recursive)/i.test(t)) : !rest.includes("-delete")) return;
        const paths = rest.filter((t) => !t.startsWith("-"));
        const atStart = i === 0 || (i === 1 && tokens[0] === "sudo");
        const filter = program === "find" && rest.some((t) => /^-(?!(xdev|mount|depth|type|mindepth|maxdepth|delete)$)/.test(t));
        if (filter && (paths.some(isDisk) || paths.some(isHome))) {
          add(runs, atStart, {
            danger: true, rank: 90, undo: ONLY_BACKUP, label: "find -delete",
            does: `Searches ${paths.some(isDisk) ? "this whole computer" : "your home folder"} and deletes everything that it finds.`,
            approveIf: `you asked for this, you know what it finds, ${HAS_BACKUP}`,
          });
        } else if (paths.some(isDisk)) {
          add(runs, atStart, {
            danger: true, rank: 99, undo: ONLY_BACKUP, label: program === "rm" ? "rm -r /" : "find / -delete",
            does: "Deletes everything on this computer that it can reach.", approveIf: `you asked for the whole disk to be wiped, ${HAS_BACKUP}`,
          });
        } else if (paths.some(isHome)) {
          add(runs, atStart, {
            danger: true, rank: 98, undo: ONLY_BACKUP, label: program === "rm" ? "rm -r ~" : "find ~ -delete",
            does: "Deletes everything in your home folder: documents, photos, projects and settings.",
            approveIf: `you asked for your whole home folder to be deleted, ${HAS_BACKUP}`,
          });
        } else if (program === "rm" && paths.some((p) => /^(\/|~|\$HOME)/.test(p))) {
          const path = nameOf(paths.find((p) => /^(\/|~|\$HOME)/.test(p)));
          add(runs, atStart, {
            danger: true, rank: 75, undo: ONLY_BACKUP, label: label("rm", path),
            does: `Deletes ${path ? quoted(path) : "a folder"} and everything in it${andOthers(paths.length - 1, "place")}.`,
            approveIf: `you asked for this to be deleted, ${HAS_BACKUP}`,
          });
        }
      });
    }
    if (/\bmkfs\./i.test(text)) {
      add(runs, false, { danger: true, rank: 97, undo: ONLY_BACKUP, label: "mkfs", does: "Erases a whole disk, or a part of one.", approveIf: `you asked for this disk to be erased, ${HAS_BACKUP}` });
    }
    if (/\bdd\s+if=/i.test(text)) {
      add(runs, false, { danger: true, rank: 96, undo: ONLY_BACKUP, label: "dd", does: "Writes straight over a disk or a file.", approveIf: `you asked for this, you checked what it writes to, ${HAS_BACKUP}` });
    }
    if (/:\(\)\{\s*:\|:&\s*\};:/.test(text)) {
      findings.push({
        danger: true, rank: 78, certain: runs, does: "Starts copies of itself until the computer stops answering.",
        undo: "Yes, by restarting the computer. Unsaved work is lost.", approveIf: "you want this computer to stop answering.",
      });
    }
  };
  for (const field of fields) readOne(field);
  if (findings.length === 0 && fields.length > 1) readOne({ key: fields[0].key, text: fields.map((f) => f.text).join(" ") });
  return findings;
}

// ---- Keys and passwords

const SSH_USE = /(?<![\w.-])(ssh-keygen|ssh-copy-id|sftp|scp|ssh)\s(?:[^\n;|&]{0,200}\s)?-[a-z]{0,5}[if]\s{0,5}["'\\]{0,3}[^\s"';|&<>]{0,200}\.ssh[/\\]{0,4}([\w.-]{0,100})/gi;
const SSH_COPY = /\b(?:cp|scp|rsync|mv|ditto)\s[^\n;|&]{0,300}\.ssh["'/\\]{0,5}\s+[^\s;&|#]/i;
const NEW_KEYS = "No. Once someone else has a key, only making a new one helps.";

function explainSshUse(text: string): Finding[] {
  const findings = [...text.matchAll(SSH_USE)].map(([, program, raw]): Finding => {
    const name = nameOf(raw);
    const key = `your private SSH key${name ? ` ${quoted(name)}` : ""}`;
    switch (program.toLowerCase()) {
      case "ssh-keygen":
        return {
          danger: true, rank: 62, does: name ? `Makes or changes the SSH key ${quoted(name)}.` : "Makes or changes an SSH key.",
          undo: "No, if it replaces a key you already have.", approveIf: "you asked for this key, and it doesn't replace one you use.",
        };
      case "ssh-copy-id":
        return {
          danger: true, rank: 61, does: `Lets ${key} log in to another computer from now on.`,
          undo: "Yes, by removing the key on that computer.", approveIf: "you asked for this, and you know that computer.",
        };
      default:
        return {
          danger: true, rank: 60, does: `${/^ssh$/i.test(program) ? "Logs in to another computer" : "Copies files to or from another computer"} with ${key}.`,
          undo: "Haltwing can't tell. It depends on what it does on the other computer.",
          approveIf: "you asked for this, and the call below names a computer you know.",
        };
    }
  });
  if (SSH_COPY.test(text)) {
    findings.push({
      danger: true, rank: 72, does: "Copies your .ssh folder, which holds your private keys, to another place.",
      undo: NEW_KEYS, approveIf: "you asked for this copy, and you know who can read the new place.",
    });
  }
  return findings;
}

function envFile(text: string): string {
  const names = new Set([...text.matchAll(/(?<![\w?])\.env(?![a-z0-9])[\w.-]{0,60}/gi)].slice(0, 50).map((m) => m[0].replace(/[.-]+$/, "")));
  return names.size === 1 ? nameOf([...names][0]) : "";
}

// ---- Tools known by their name

const wordsOf = (toolName: string) => splitWords(toolName).toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
const LOOKS_UP = /^(get|list|search|retrieve|read|fetch|find|view|show|count|describe)$/;
const CHANGES = /^(create|update|delete|send|pay|void|finalize|cancel|make|issue|process|add|remove|set|run|execute|capture|confirm|approve|submit)$/;
const DOES: Record<string, string> = {
  delete: "deletes", remove: "removes", destroy: "destroys", drop: "deletes", purge: "deletes", terminate: "ends", deactivate: "switches off",
  suspend: "switches off", wipe: "erases", erase: "erases", truncate: "empties", cancel: "cancels", pause: "pauses",
};
/** These can often be switched on again. */
const MILD = ["deactivate", "suspend", "cancel", "pause"];
const JOINS = /^(from|by|for|in|with|using|via|and|or|permanently|force|now|async|sync|bulk|batch|tool|v?\d+)$/;

/** The one thing a call names, such as an id. With more than one, the agent could pick which one is shown here. */
function onlyValue(args: unknown): string {
  if (typeof args !== "object" || args === null) return "";
  const values = Object.values(args).filter((v) => typeof v !== "boolean");
  if (values.length !== 1 || (typeof values[0] !== "string" && typeof values[0] !== "number")) return "";
  return nameOf(String(values[0]));
}

/** "a user", "an app", "users". */
function withArticle(words: string[]): string {
  const article = /[^s]s$/.test(words.at(-1)!) ? "" : /^([aeio]|u(?!s|ni)|[rs]\d)/.test(words[0]) ? "an " : "a ";
  return article + words.join(" ");
}

function explainDelete(toolName: string, args: unknown): Finding | null {
  const words = wordsOf(toolName);
  const at = words.findIndex((w) => w in DOES);
  if (at < 0) return null;
  // delete_project_by_id, or project_delete.
  const after = words.slice(at + 1);
  const cut = after.findIndex((w) => JOINS.test(w));
  const thing = (cut === 0 || after.length === 0 ? words.slice(0, at) : after.slice(0, cut < 0 ? undefined : cut)).slice(0, 5);
  if (thing.length === 0) return null;
  const last = thing.at(-1)!;
  const named = onlyValue(args);
  const mild = MILD.includes(words[at]) || (words[at] === "remove" && after.includes("from"));
  const source = after.slice(after.indexOf("from") + 1);
  const from = after.includes("from") && source.length > 0 ? ` from ${withArticle(source)}` : "";
  return {
    danger: !mild, rank: 68,
    does: `Going by its name, this ${DOES[words[at]]} ${withArticle(thing)}${from}${named ? `: ${quoted(named)}` : ""}.`,
    undo: mild ? CANT_TELL : "Haltwing can't tell. Expect that it can't be undone.",
    approveIf: `you asked for this, and the call below names the right ${last}.`,
  };
}

/** Every field with this name, at any depth. */
function valuesNamed(args: unknown, name: RegExp): unknown[] {
  const found: unknown[] = [];
  const todo = [args];
  while (todo.length > 0) {
    const next = todo.pop();
    if (typeof next !== "object" || next === null) continue;
    for (const [key, value] of Object.entries(next)) {
      if (name.test(key)) found.push(value);
      todo.push(value);
    }
  }
  return found;
}

function explainMoney(toolName: string, args: unknown): Finding | null {
  const words = wordsOf(toolName);
  const has = (word: RegExp) => words.some((w) => word.test(w));
  const amounts = valuesNamed(args, /amount/i);
  const amount = amounts.length === 1 && /^\d{1,15}(\.\d{1,8})?$/.test(String(amounts[0])) ? String(amounts[0]) : "";
  const currencies = valuesNamed(args, /^currency$/i);
  const currency = currencies.length === 1 && /^[a-z]{3}$/i.test(String(currencies[0])) ? ` ${String(currencies[0]).toLowerCase()}` : "";
  // Not if the field is called amount_usd or amount_cents.
  const cents = valuesNamed(args, /^amount$/i).length > 0;
  const how = amount ? ` The amount in the call is ${quoted(amount + currency)}.${cents ? " Some tools count in cents." : ""}` : "";
  const right = "you asked for this, and the amount and the person are right.";
  if (words.some((w) => LOOKS_UP.test(w)) && !words.some((w) => w === "and" || CHANGES.test(w))) {
    return {
      danger: false, rank: 20, does: "Going by its name, this only looks something up about payments. Haltwing can't see what the tool really does.",
      undo: CANT_TELL, approveIf: "you asked for this, and you know this tool only reads.",
    };
  }
  if (has(/^refund(s|ed)?$/)) {
    return {
      danger: true, rank: 69, does: `Going by its name, this gives money back to a customer.${how || (amounts.length === 0 ? " No amount is given, so it may be all of it." : "")}`,
      undo: "No. Money that was given back can't be pulled back.", approveIf: right,
    };
  }
  if (has(/^payouts?$/)) {
    return { danger: true, rank: 69, does: `Going by its name, this pays money out.${how}`, undo: "No. Money that has left is hard to get back.", approveIf: right };
  }
  if (has(/^charges?$/)) {
    return { danger: true, rank: 69, does: `Going by its name, this takes money from a customer.${how}`, undo: "Only by giving it back. The customer sees both.", approveIf: right };
  }
  if (has(/^transfers?$/) && (amount || has(/^(money|funds?|payments?|bank|wire|stripe|balance)$/))) {
    return { danger: true, rank: 69, does: `Going by its name, this moves money.${how}`, undo: "No. Money that has left is hard to get back.", approveIf: right };
  }
  if (has(/^transfers?$/)) {
    return {
      danger: false, rank: 30, does: "Going by its name, this hands something over: money, a file or who owns something.",
      undo: CANT_TELL, approveIf: "you asked for this, and the call below says the right thing and the right person.",
    };
  }
  if (has(/^invoices?$/)) {
    return {
      danger: true, rank: 55, does: `Going by its name, this makes, changes or sends a bill.${how}`, undo: "Haltwing can't tell. A bill that was sent has been seen.", approveIf: right,
    };
  }
  if (has(/^stripe$/)) {
    return { danger: false, rank: 40, does: `Does something in Stripe, where real money is.${how}`, undo: CANT_TELL, approveIf: "you asked for this, and you know what this tool does." };
  }
  return null;
}

const ADDRESS = /^([\w.+-]{1,64}@[\w.-]{1,100}\.[a-z]{2,20}|\+?[\d ()-]{6,20})$/i;

function explainMessage(toolName: string, args: unknown): Finding {
  const words = wordsOf(toolName);
  const kind = words.includes("sms") ? "a text message" : words.some((w) => /^e?mails?$/.test(w)) ? "an email" : "a message";
  const verb = words.includes("forward") ? "forwards" : "sends";
  const bulk = words.some((w) => /^(bulk|broadcasts?)$/.test(w));
  const to = valuesNamed(args, /^((to|cc|bcc)_?)?(to|cc|bcc|recipients?|phone(_?numbers?)?|e?mails?|(e?mail_?)?address)$/i)
    .flatMap((v) => stringsIn(v))
    .flatMap((v) => v.split(/[,;]/))
    .map((v) => v.trim())
    .filter(Boolean);
  const known = to.every((v) => ADDRESS.test(v));
  const one = to.length === 1 && known ? nameOf(to[0]) : "";
  const many = bulk || to.length > 10;
  const who = bulk ? " to many people at once" : one ? ` to ${quoted(one)}` : known && to.length > 1 ? ` to ${to.length} addresses` : "";
  return {
    danger: many, rank: many ? 58 : 35, does: `Going by its name, this ${verb} ${kind}${who}.`,
    undo: "No. A message that was sent can't be taken back.",
    approveIf: "you asked for this message, and you read who gets it and what it says.",
  };
}

/** Sharing a file, or putting something where everyone can see it. */
function explainPublic(toolName: string, args: unknown): Finding {
  const words = wordsOf(toolName);
  if (words.includes("share")) {
    const open = valuesNamed(args, /^(permission_?id|type|access|visibility)$/i).some((v) => typeof v === "string" && /^(anyone\w{0,20}|public)$/i.test(v));
    const to = valuesNamed(args, /^(e?mail(_?address)?|to|recipients?)$/i).flatMap((v) => stringsIn(v));
    const one = to.length === 1 && ADDRESS.test(to[0]) ? nameOf(to[0]) : "";
    return {
      danger: open, rank: open ? 57 : 34,
      does: `Going by its name, this shares a file${open ? " with everyone who has the link" : one ? ` with ${quoted(one)}` : ""}.`,
      undo: "Only in part. You can stop sharing, but not take back what was seen or copied.", approveIf: "you asked for this, and the call below names the right file and the right people.",
    };
  }
  return {
    danger: false, rank: 33, does: "Going by its name, this publishes something for everyone to see.",
    undo: "Only in part. You can often take it down, but not what was seen or copied.", approveIf: "you asked for this, and it's ready for everyone to see.",
  };
}

function explainBranch(toolName: string): Finding {
  const words = wordsOf(toolName);
  const sure = "and the call below names the right branch.";
  if (words.includes("merge")) {
    return { danger: false, rank: 36, does: "Going by its name, this brings the changes of a database branch into the main database.", undo: CANT_TELL, approveIf: `you tested these changes, ${sure}` };
  }
  return {
    danger: true, rank: 66, does: `Going by its name, this ${words.includes("reset") ? "resets" : "deletes"} a copy of a database, with the data in it.`,
    undo: "Haltwing can't tell. Expect that it can't be undone.", approveIf: `you know that nobody needs the data in it, ${sure}`,
  };
}

function explainGraphql(money: boolean): Finding {
  return money
    ? { danger: true, rank: 69, does: "Gives money back or takes it, through GraphQL.", undo: "No. Money that has moved is hard to get back.", approveIf: "you asked for this, and the call below says the right order and amount." }
    : { danger: true, rank: 65, does: "Deletes or cancels something, or changes what is live, through GraphQL.", undo: "Haltwing can't tell. Expect that it can't be undone.", approveIf: "you asked for this, and the call below names the right thing." };
}

// ---- All together

/** For a default rule that caught something that none of the above can name. */
const ALWAYS_BAD = [...SQL_RULES, "block-shell-wipe", "approve-wide-delete"];

function unclear(call: HeldCall): Finding {
  const { id, description } = call.rules[0] ?? { id: "", description: "" };
  // Written by whoever wrote the config. In one line, and without the quotes that mark a name.
  const words = showHidden(hideSecrets(`${description || id}`.replace(/\s+/g, " ").trim())).replace(/"/g, "'");
  const rule = words.length > 200 ? `${words.slice(0, 197)}...` : words;
  const bad = ALWAYS_BAD.includes(id) && !SEARCHES.test(call.toolName);
  return {
    danger: bad, rank: 1,
    does: `Haltwing can't tell what this does.${rule ? ` It was held by this rule: ${rule.replace(/\.$/, "")}.` : ""}`,
    undo: bad ? "Haltwing can't tell. Expect that only a backup brings it back." : CANT_TELL,
    approveIf: "you asked for this, and you understand the call below.",
  };
}

export function explainCall(call: HeldCall): DecisionHelp {
  const { toolName, args, rules } = call;
  const matched = (id: string) => rules.some((rule) => rule.id === id);
  const routine = plainSearch(call);
  const fields = fieldsOf(args);
  const { findings, more } = routine ? { findings: [routine], more: false } : explainSql(toolName, fields);
  if (!routine) {
    findings.push(...explainCommands(toolName, fields));
    const text = fields.map((f) => f.text).join("\n");
    if (matched("approve-ssh-key-use")) findings.push(...explainSshUse(text));
    if (matched("block-secret-exfil")) {
      findings.push({
        danger: true, rank: 71, does: "Opens a file that holds private keys or passwords.",
        undo: "No. Once a key or password was read, only changing it helps.", approveIf: "you asked for this, and the agent may see what is in that file.",
      });
    } else if (matched("approve-env-mention")) {
      const file = envFile(text);
      findings.push({
        danger: false, rank: 25, does: `Mentions ${file ? `a ${quoted(file)} file` : 'a ".env" file'}. Such files hold passwords and keys. Haltwing can't tell if this reads it.`,
        undo: "Haltwing can't tell. Once a password was read, only changing it helps.", approveIf: "you know why this file is mentioned, and the agent may see what is in it.",
      });
    }
    for (const [id, explain] of [
      ["approve-destructive-tool", explainDelete], ["approve-money-movement", explainMoney], ["approve-bulk-outbound", explainMessage],
      ["approve-message-to-people", explainMessage], ["approve-going-public", explainPublic], ["approve-data-branch", explainBranch],
      ["approve-graphql-delete", () => explainGraphql(false)], ["approve-graphql-money", () => explainGraphql(true)],
    ] as const) {
      const finding = matched(id) ? explain(toolName, args) : null;
      if (finding) findings.push(finding);
    }
  }
  if (findings.length === 0) findings.push(unclear(call));
  const [worst, ...others] = findings.toSorted((a, b) => Number(b.danger) - Number(a.danger) || b.rank - a.rank);
  const tool = nameOf(toolName);
  return {
    verdict: routine ? "LOOKS ROUTINE" : worst.danger ? "LOOKS DANGEROUS" : "CHECK FIRST",
    does: worst.does,
    ...((more || others.some((f) => f.does !== worst.does)) && { more: MORE }),
    undo: worst.undo,
    approveIf: worst.approveIf,
    target: worst.certain && worst.label ? worst.label : tool ? `The ${tool} call` : "The call",
    asked: call.asked ?? "",
    recent: call.recent ?? [],
  };
}

/** "12 seconds", "2 minutes". */
export function duration(ms: number): string {
  const [n, unit] = ms < 100_000 ? [Math.max(1, Math.round(ms / 1000)), "second"] : ms < 100 * 60_000 ? [Math.round(ms / 60_000), "minute"] : [Math.round(ms / 3_600_000), "hour"];
  return `${n} ${unit}${n === 1 ? "" : "s"}`;
}

interface Decided {
  status: string;
  decidedAt?: string;
  serverId: string;
  toolName: string;
  help?: Pick<DecisionHelp, "target">;
}

/**
 * What to say once a call was refused, or undefined if it isn't certain that it was. A held call only goes on to the server
 * after "approved", so with any other decision on record it was never sent.
 */
export function neverReached({ status, decidedAt, serverId, toolName, help }: Decided): string | undefined {
  if (!decidedAt || !["denied", "killed", "timed_out"].includes(status)) return undefined;
  const tool = nameOf(toolName);
  return `${help?.target || (tool ? `The ${tool} call` : "The call")} never reached ${nameOf(serverId) || "the server"}. Nothing was changed by this call.`;
}
