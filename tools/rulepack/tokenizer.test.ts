import { describe, expect, test } from "vitest";
import { tokenize, YaraSyntaxError } from "./tokenizer.ts";

const kindsOf = (text: string) => tokenize(text).map(({ kind, text }) => [kind, text]);

describe("tokenize", () => {
  test("tells a hex string from the braces of a rule", () => {
    const tokens = kindsOf("rule a { strings: $h = { 4D 5A [2-4] ?? } condition: $h }");
    expect(tokens.filter(([kind]) => kind === "hex")).toEqual([["hex", "{ 4D 5A [2-4] ?? }"]]);
    expect(tokens.at(-1)).toEqual(["symbol", "}"]);
  });

  test("keeps braces, quotes and comment marks inside strings", () => {
    const text = String.raw`$a = "} // \" /* {"`;
    expect(kindsOf(text).at(-1)).toEqual(["string", String.raw`"} // \" /* {"`]);
  });

  test("reads a regular expression with slashes, quotes and flags as one token", () => {
    const regex = String.raw`/https?:\/\/[^\/"]+/i`;
    expect(kindsOf(`$r = ${regex} wide`).slice(2)).toEqual([
      ["regex", regex],
      ["word", "wide"],
    ]);
  });

  test("keeps comments with their place in the text", () => {
    const text = "/* one */ rule // two\nb";
    const comments = tokenize(text).filter(({ kind }) => kind === "comment");
    expect(comments.map(({ start, end }) => text.slice(start, end))).toEqual([
      "/* one */",
      "// two",
    ]);
  });

  test("names the line of text it can't read", () => {
    const unclosed = 'rule a {\n  strings:\n    $a = "never closed\n}';
    expect(() => tokenize(unclosed)).toThrow(YaraSyntaxError);
    expect(() => tokenize(unclosed)).toThrow("line 3");
  });
});
