export type TokenKind =
  "word" | "pattern" | "number" | "string" | "regex" | "hex" | "comment" | "symbol";

export type Token = { kind: TokenKind; text: string; start: number; end: number };

export class YaraSyntaxError extends Error {
  constructor(problem: string, text: string, position: number) {
    super(`${problem} on line ${text.slice(0, position).split("\n").length}`);
    this.name = "YaraSyntaxError";
  }
}

const WHITESPACE = /\s+/y;
const COMMENT = /\/\/[^\n]*|\/\*[\s\S]*?\*\//y;
const STRING = /"(?:[^"\\\n]|\\.)*"/y;
const REGEX = /\/(?:[^/\\\n]|\\.)+\/[a-z]*/y;
const HEX_BODY = /\{(?:[^}/]|\/\/[^\n]*|\/\*[\s\S]*?\*\/)*\}/y;
const PATTERN = /[$#@!][A-Za-z0-9_]*\*?/y;
const WORD = /[A-Za-z_][A-Za-z0-9_]*/y;
const NUMBER = /0x[0-9a-fA-F_]+|0o[0-7_]+|[0-9][0-9_]*(?:\.[0-9]+)?(?:KB|MB)?/y;
const SYMBOL = /\.\.|==|!=|<=|>=|<<|>>|[{}()[\]:=<>+\-*\\%&|^~.,]/y;

const shapes: [TokenKind, RegExp][] = [
  ["string", STRING],
  ["regex", REGEX],
  ["word", WORD],
  ["number", NUMBER],
  ["pattern", PATTERN],
  ["symbol", SYMBOL],
];

function matchAt(shape: RegExp, text: string, position: number): string | undefined {
  shape.lastIndex = position;
  return shape.exec(text)?.[0];
}

function nextToken(text: string, start: number, previous: Token | undefined): Token {
  const token = (kind: TokenKind, found: string) => ({
    kind,
    text: found,
    start,
    end: start + found.length,
  });
  const comment = matchAt(COMMENT, text, start);
  if (comment !== undefined) return token("comment", comment);
  if (text.startsWith("!=", start)) return token("symbol", "!=");
  if (text[start] === "{" && previous?.text === "=") {
    const hex = matchAt(HEX_BODY, text, start);
    if (hex === undefined) throw new YaraSyntaxError("Unfinished hex string", text, start);
    return token("hex", hex);
  }
  for (const [kind, shape] of shapes) {
    const found = matchAt(shape, text, start);
    if (found !== undefined) return token(kind, found);
  }
  throw new YaraSyntaxError(`Unexpected ${JSON.stringify(text[start])}`, text, start);
}

export function tokenize(text: string): Token[] {
  const tokens: Token[] = [];
  let previous: Token | undefined;
  let position = 0;
  while (position < text.length) {
    const blank = matchAt(WHITESPACE, text, position);
    if (blank !== undefined) {
      position += blank.length;
      continue;
    }
    const token = nextToken(text, position, previous);
    tokens.push(token);
    if (token.kind !== "comment") previous = token;
    position = token.end;
  }
  return tokens;
}
