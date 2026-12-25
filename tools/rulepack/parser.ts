import { type Token, tokenize, YaraSyntaxError } from "./tokenizer.ts";

export type MetaEntry = { key: string; value: string | number | boolean };

export type Rule = {
  name: string;
  private: boolean;
  global: boolean;
  tags: string[];
  meta: MetaEntry[];
  modules: string[];
  references: string[];
  notice: string | undefined;
  strings: string;
  condition: string;
  text: string;
  line: number;
};

export type RuleFile = { includes: string[]; rules: Rule[] };

const conditionKeywords = new Set(
  (
    "all and any ascii at base64 base64wide contains defined endswith entrypoint false filesize for " +
    "fullword icontains iendswith iequals in istartswith matches nocase none not of or startswith " +
    "them true wide with xor int8 int16 int32 int8be int16be int32be uint8 uint16 uint32 uint8be " +
    "uint16be uint32be float32 float64 float32be float64be"
  ).split(" "),
);

const sections = new Set(["meta", "strings", "condition"]);
const LICENCE_NOTICE = /licen[cs]e|redistribut|all rights reserved/i;
const DISABLED_RULE = /\brule\s+\w+[^{}]*\{/;

const escapes: Record<string, string> = { n: "\n", t: "\t", r: "\r" };
const unquote = (literal: string) =>
  literal
    .slice(1, -1)
    .replace(/\\(x[0-9a-fA-F]{2}|.)/g, (_, code: string) =>
      code.length === 3
        ? String.fromCharCode(Number.parseInt(code.slice(1), 16))
        : (escapes[code] ?? code),
    );

function declaredVariables(tokens: Token[]): Set<string> {
  const variables = new Set<string>();
  tokens.forEach((token, index) => {
    if (token.text === "for") {
      let position = index + 1;
      const names: string[] = [];
      while (position < tokens.length && tokens[position]?.text !== "in") {
        const candidate = tokens[position];
        if (candidate?.text === "of" || candidate?.text === ":") return;
        if (candidate?.text === "," || candidate?.kind === "word") names.push(candidate.text);
        else names.length = 0;
        position += 1;
      }
      for (const name of names) if (!conditionKeywords.has(name)) variables.add(name);
    }
    const assigned = tokens[index + 1]?.text === "=" && token.kind === "word";
    if (assigned) variables.add(token.text);
  });
  return variables;
}

function namesUsed(condition: Token[]): string[] {
  const variables = declaredVariables(condition);
  const names = condition.flatMap((token, index) => {
    const isMember = condition[index - 1]?.text === ".";
    if (token.kind !== "word" || isMember) return [];
    if (conditionKeywords.has(token.text) || variables.has(token.text)) return [];
    const isWildcard =
      condition[index + 1]?.text === "*" && [",", ")"].includes(condition[index + 2]?.text ?? "");
    return [isWildcard ? `${token.text}*` : token.text];
  });
  return [...new Set(names)];
}

class Reader {
  readonly #text: string;
  readonly #tokens: Token[];
  #position = 0;
  #line = 1;
  #lineOffset = 0;
  notice: string | undefined;

  constructor(text: string) {
    this.#text = text;
    this.#tokens = tokenize(text);
  }

  #skipComments(collectNotices: boolean) {
    while (this.#tokens[this.#position]?.kind === "comment") {
      const comments = [this.#tokens[this.#position]?.text ?? ""];
      this.#position += 1;
      while (comments[0]?.startsWith("//") && this.#tokens[this.#position]?.text.startsWith("//")) {
        comments.push(this.#tokens[this.#position]?.text ?? "");
        this.#position += 1;
      }
      const block = comments.join("\n");
      const isNotice = LICENCE_NOTICE.test(block) && !DISABLED_RULE.test(block);
      if (collectNotices && isNotice) this.notice = block;
    }
  }

  peekOutsideRules(): Token | undefined {
    this.#skipComments(true);
    return this.#tokens[this.#position];
  }

  peek(): Token | undefined {
    this.#skipComments(false);
    return this.#tokens[this.#position];
  }

  next(expected?: string): Token {
    const token = this.peek();
    if (token === undefined) {
      throw new YaraSyntaxError("Unexpected end of file", this.#text, this.#text.length);
    }
    if (expected !== undefined && token.text !== expected) {
      throw new YaraSyntaxError(
        `Expected ${JSON.stringify(expected)} but found ${JSON.stringify(token.text)}`,
        this.#text,
        token.start,
      );
    }
    this.#position += 1;
    return token;
  }

  isSectionStart(): boolean {
    const token = this.peek();
    if (token === undefined || !sections.has(token.text)) return false;
    return this.#tokens[this.#position + 1]?.text === ":";
  }

  slice(start: number, end: number): string {
    return this.#text.slice(start, end);
  }

  lineAt(offset: number): number {
    for (let index = this.#lineOffset; index < offset; index += 1) {
      if (this.#text[index] === "\n") this.#line += 1;
    }
    this.#lineOffset = offset;
    return this.#line;
  }
}

function readMeta(reader: Reader): MetaEntry[] {
  const entries: MetaEntry[] = [];
  while (reader.peek()?.text !== "}" && !reader.isSectionStart()) {
    const key = reader.next().text;
    reader.next("=");
    const token = reader.next();
    if (token.kind === "string") entries.push({ key, value: unquote(token.text) });
    else if (token.text === "-") entries.push({ key, value: -Number(reader.next().text) });
    else if (token.kind === "number") entries.push({ key, value: Number(token.text) });
    else entries.push({ key, value: token.text === "true" });
  }
  return entries;
}

function readSection(reader: Reader): Token[] {
  const tokens: Token[] = [];
  while (reader.peek()?.text !== "}" && !reader.isSectionStart()) tokens.push(reader.next());
  return tokens;
}

function readRule(reader: Reader, imports: ReadonlySet<string>): Rule {
  const notice = reader.notice;
  const modifiers = new Set<string>();
  const start = reader.peek()?.start ?? 0;
  while (reader.peek()?.text === "private" || reader.peek()?.text === "global") {
    modifiers.add(reader.next().text);
  }
  reader.next("rule");
  const name = reader.next().text;
  const tags: string[] = [];
  if (reader.peek()?.text === ":") {
    reader.next();
    while (reader.peek()?.text !== "{") tags.push(reader.next().text);
  }
  reader.next("{");
  let meta: MetaEntry[] = [];
  const bodies = { strings: [] as Token[], condition: [] as Token[] };
  while (reader.isSectionStart()) {
    const section = reader.next().text;
    reader.next(":");
    if (section === "meta") meta = readMeta(reader);
    else bodies[section === "strings" ? "strings" : "condition"] = readSection(reader);
  }
  const end = reader.next("}").end;
  const used = namesUsed(bodies.condition);
  const source = (tokens: Token[]) =>
    reader.slice(tokens[0]?.start ?? end, tokens.at(-1)?.end ?? end);
  return {
    name,
    private: modifiers.has("private"),
    global: modifiers.has("global"),
    tags,
    meta,
    modules: used.filter((word) => imports.has(word)),
    references: used.filter((word) => !imports.has(word)),
    notice,
    strings: source(bodies.strings),
    condition: source(bodies.condition),
    text: reader.slice(start, end),
    line: reader.lineAt(start),
  };
}

export function parseRules(text: string): RuleFile {
  const reader = new Reader(text);
  const imports = new Set<string>();
  const includes: string[] = [];
  const rules: Rule[] = [];
  for (let token = reader.peekOutsideRules(); token; token = reader.peekOutsideRules()) {
    if (token.text === "import") {
      reader.next();
      imports.add(unquote(reader.next().text));
    } else if (token.text === "include") {
      reader.next();
      includes.push(unquote(reader.next().text));
    } else {
      rules.push(readRule(reader, imports));
    }
  }
  return { includes, rules };
}
