import { describe, expect, test } from "vitest";
import { parseRules } from "./parser.ts";

const only = (text: string) => {
  const [rule, ...others] = parseRules(text).rules;
  expect(others).toEqual([]);
  if (rule === undefined) throw new Error("no rule was found");
  return rule;
};

describe("parseRules", () => {
  test("splits a file into rules with their own text and line", () => {
    const first = 'rule one : tag { meta: author = "A" condition: true }';
    const second = "private rule two\n{\n  condition: one\n}";
    const { rules } = parseRules(`import "pe"\n\n${first}\n${second}\n`);
    expect(rules.map(({ name, line, text }) => ({ name, line, text }))).toEqual([
      { name: "one", line: 3, text: first },
      { name: "two", line: 4, text: second },
    ]);
    expect(rules.map((rule) => rule.private)).toEqual([false, true]);
  });

  test("reads every kind of meta value and keeps repeated keys", () => {
    const { meta } = only(
      String.raw`rule a { meta: author = "A \"B\" \x43" author = "D" score = 75 low = -5 live = true condition: true }`,
    );
    expect(meta).toEqual([
      { key: "author", value: 'A "B" C' },
      { key: "author", value: "D" },
      { key: "score", value: 75 },
      { key: "low", value: -5 },
      { key: "live", value: true },
    ]);
  });

  test("tells modules, loop variables and unknown names apart", () => {
    const { modules, references } = only(`
      import "pe"
      rule a {
        strings: $a = "x"
        condition:
          for any s in pe.sections : ( s.name == ".text" ) and
          for all i in (1..#a) : ( @a[i] < filesize ) and
          filename == "x" and any of (helper_*) and uint16(0) == 0x5a4d
      }`);
    expect(modules).toEqual(["pe"]);
    expect(references).toEqual(["filename", "helper_*"]);
  });

  test("hands a licence notice to the rules after it, but not one of a disabled rule", () => {
    const { rules } = parseRules(`
      rule before { condition: true }
      // License: MIT
      // Copyright someone
      rule under { condition: true }
      /* rule off { meta: license = "CC BY-NC 4.0" condition: true } */
      rule after { condition: true }`);
    const notice = "// License: MIT\n// Copyright someone";
    expect(rules.map((rule) => rule.notice)).toEqual([undefined, notice, notice]);
  });

  test("reports files that include others and global rules", () => {
    const file = parseRules('include "other.yar" global rule a { condition: true }');
    expect(file.includes).toEqual(["other.yar"]);
    expect(file.rules[0]?.global).toBe(true);
  });

  test("names the line where a rule breaks off", () => {
    expect(() => parseRules("rule a {\n  condition: true\n")).toThrow("line 3");
  });
});
