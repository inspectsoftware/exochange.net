import { describe, expect, test } from "vitest";
import { parseRules } from "./parser.ts";
import { keyOf, type SourcedRule, selectRules } from "./select.ts";

const sourced = (text: string, path = "rules.yar"): SourcedRule[] =>
  parseRules(text).rules.map((rule) => ({ ...rule, source: "example", path, licence: "MIT" }));

const reasonsFor = (text: string, path?: string) =>
  Object.fromEntries(
    selectRules(sourced(text, path), new Set()).dropped.map(({ rule, reason }) => [
      rule.name,
      reason,
    ]),
  );

const windowsProgram = "uint16(0) == 0x5a4d";

describe("selectRules", () => {
  test.each([
    ["linux in the name", "rule MAL_Linux_Bot { condition: filesize < 1KB }", "other-platform"],
    ["an ELF header", "rule Bot { condition: uint32(0) == 0x464c457f }", "other-platform"],
    ["the elf module", 'import "elf" rule Bot { condition: elf.type == 2 }', "other-platform"],
    ["a web shell", "rule WEBSHELL_a { condition: filesize < 1KB }", "webshell"],
    ["a network device", "rule EXPL_Citrix_a { condition: filesize < 1KB }", "appliance"],
    ["a log file", "rule LOG_EXPL_a { condition: filesize < 1KB }", "log-file"],
    ["process memory", "rule Beacon_in_memory { condition: filesize < 1KB }", "memory-only"],
    ["hunting", `rule M_Hunting_a { condition: ${windowsProgram} }`, "hunting"],
    ["a low score", `rule a { meta: score = 55 condition: ${windowsProgram} }`, "low-score"],
    [
      "a missing module",
      'import "cuckoo" rule a { condition: cuckoo.sync.mutex(/a/) }',
      "unsupported-module",
    ],
    ["a missing variable", 'rule a { condition: filename == "a.exe" }', "external-variable"],
    ["a global rule", "global rule a { condition: filesize < 1KB }", "global-rule"],
    ["a helper nobody needs", "private rule a { condition: filesize < 1KB }", "unused-helper"],
  ])("drops a rule for %s", (_, text, reason) => {
    expect(Object.values(reasonsFor(text))).toEqual([reason]);
  });

  test("keeps Windows programs whatever their name says", () => {
    const text = `rule HKTL_PHP_Linux_Exchange_Tool { condition: ${windowsProgram} }`;
    expect(reasonsFor(text)).toEqual({});
  });

  test("doesn't take an excluded Windows header for a Windows rule", () => {
    const text = `rule WEBSHELL_a { condition: filesize < 1KB and not ( ${windowsProgram} ) }`;
    expect(reasonsFor(text)).toEqual({ WEBSHELL_a: "webshell" });
  });

  test("judges the file name too", () => {
    const text = "rule a { condition: filesize < 1KB }";
    expect(reasonsFor(text, "yara/mal_lnx_bot.yar")).toEqual({ a: "other-platform" });
  });

  test("drops rules whose licence isn't known", () => {
    const [rule] = sourced("rule a { condition: filesize < 1KB }");
    if (rule === undefined) throw new Error("no rule was found");
    const { dropped } = selectRules([{ ...rule, licence: undefined }], new Set());
    expect(dropped.map(({ reason }) => reason)).toEqual(["licence-not-allowed"]);
  });

  test("keeps the first of two rules with one name", () => {
    const rules = sourced("rule a { condition: true } rule a { condition: false }");
    const { kept, dropped } = selectRules(rules, new Set());
    expect(kept).toEqual([rules[0]]);
    expect(dropped).toEqual([{ rule: rules[1], reason: "duplicate-name" }]);
  });

  test("follows dependencies until nothing broken is left", () => {
    const text = `
      private rule helper { condition: ${windowsProgram} }
      private rule lonely { condition: MAL_Linux_a }
      rule uses_helper { condition: helper }
      rule MAL_Linux_a { condition: filesize < 1KB }
      rule needs_dropped { condition: MAL_Linux_a }
      rule needs_that { condition: any of (needs_dropped*) }`;
    const { kept } = selectRules(sourced(text), new Set());
    expect(kept.map(({ name }) => name)).toEqual(["helper", "uses_helper"]);
    expect(reasonsFor(text)).toMatchObject({
      needs_dropped: "missing-dependency",
      needs_that: "missing-dependency",
    });
  });

  test("leaves out what is excluded by hand", () => {
    const { kept, dropped } = selectRules(
      sourced("rule a { condition: true } rule b { condition: true }"),
      new Set(["example/a"]),
    );
    expect(kept.map(keyOf)).toEqual(["example/b"]);
    expect(dropped.map(({ reason }) => reason)).toEqual(["excluded"]);
  });
});
