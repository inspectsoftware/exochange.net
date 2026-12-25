import { createHash } from "node:crypto";
import { describe, expect, test } from "vitest";
import { parseFamiliesWithoutRules, parseGrades } from "./grades.ts";
import { buildPack } from "./pack.ts";
import { bsdLicence, mitLicence, packInput, rejecting, source } from "./samples.ts";

const rule = (name: string, meta = 'author = "Ada"') =>
  `rule ${name} { meta: ${meta} condition: uint16(0) == 0x5a4d }`;

describe("buildPack", () => {
  test("credits every rule and links to its line", () => {
    const text = `\n${rule("a", 'author = "Ada" description = "Finds\\ta" reference = "https://example.test/post"')}`;
    const { catalog, pack } = buildPack(packInput(text));
    expect(catalog).toEqual({
      id: createHash("sha256").update(pack).digest("hex").slice(0, 12),
      rules: {
        "example/a": {
          author: "Ada",
          licence: "MIT",
          url: `https://example.test/rules/blob/${source.commit}/yara/a%20file.yar#L2`,
          description: "Finds a",
          reference: "https://example.test/post",
          grade: "ungraded",
        },
      },
    });
  });

  test("only passes on references that are web addresses", () => {
    const { catalog } = buildPack(
      packInput(rule("a", 'author = "Ada" reference = "javascript:alert(1)"')),
    );
    expect(catalog.rules["example/a"]).not.toHaveProperty("reference");
  });

  test("fails and names a rule without an author", () => {
    expect(() => buildPack(packInput(rule("nameless", "score = 80")))).toThrow(
      "example/nameless in yara/a file.yar has no author",
    );
  });

  test("falls back to the copyright, the author of the file and the author of the source", () => {
    const authorWith = (change: object, meta = "score = 80") => {
      const input = packInput(rule("a", meta), { sources: { example: { ...source, ...change } } });
      return buildPack(input).catalog.rules["example/a"]?.author;
    };
    const authorsByFile = { "yara/a file.yar": "File author" };
    const defaultAuthor = "Source author";
    expect(authorWith({ defaultAuthor })).toBe("Source author");
    expect(authorWith({ defaultAuthor, authorsByFile })).toBe("File author");
    expect(authorWith({ defaultAuthor, authorsByFile }, 'copyright = "Holder"')).toBe("Holder");
  });

  test("refuses a source whose licence file says something else", () => {
    const input = packInput(rule("a"));
    input.files.example = [
      { path: "LICENSE", text: "All rights reserved." },
      { path: "yara/a file.yar", text: rule("a") },
    ];
    expect(() => buildPack(input)).toThrow("LICENSE isn't the text of MIT");
  });

  test("leaves out rules under a licence that isn't allowed", () => {
    const text = [
      rule("allowed", 'author = "Ada" license = "BSD 2-Clause"'),
      rule("refused", 'author = "Ada" license = "CC BY-NC 4.0"'),
    ].join("\n");
    const { catalog, dropped } = buildPack(packInput(text));
    expect(Object.keys(catalog.rules)).toEqual(["example/allowed"]);
    expect(catalog.rules["example/allowed"]?.licence).toBe("BSD-2-Clause");
    expect(dropped.map(({ reason }) => reason)).toEqual(["licence-not-allowed"]);
  });

  test("ships the licence of the source and every notice a packed rule carries", () => {
    const { licences } = buildPack(packInput(`${rule("a")}\n/*\n${bsdLicence}\n*/\n${rule("b")}`));
    expect(licences.example).toContain(mitLicence);
    expect(licences.example).toContain(bsdLicence);
    expect(licences.example).toContain("under BSD-2-Clause:\n- b, by Ada");
  });

  test("counts rules and authors per source", () => {
    const text = [rule("a"), rule("b", 'author = "Bo"'), rule("c")].join("\n");
    expect(buildPack(packInput(text)).credits).toEqual([
      {
        id: "example",
        name: "Example rules",
        licence: "MIT",
        url: "https://example.test/rules",
        commit: source.commit,
        rules: 3,
        authors: ["Ada", "Bo"],
      },
    ]);
  });

  test("leaves rejected rules out of the catalog and the credits", () => {
    const text = `${rule("good")}\n${rule("bad", 'author = "Bo"')}`;
    const built = buildPack(packInput(text, { compile: rejecting("bad") }));
    expect(Object.keys(built.catalog.rules)).toEqual(["example/good"]);
    expect(built.credits[0]).toMatchObject({ rules: 1, authors: ["Ada"] });
    expect(built.rejected).toEqual([
      { path: "example/yara/a file.yar", rule: "bad", error: "bad rule" },
    ]);
  });

  test("hands the compiler only the kept rules and the modules they use", () => {
    const text = `import "pe" import "elf"\n${rule("a")}\nrule b { meta: author = "Bo" condition: pe.is_pe }\nrule c { condition: elf.type == 2 }`;
    const { pack } = buildPack(packInput(text));
    const [file, ...others] = JSON.parse(Buffer.from(pack).toString());
    expect(others).toEqual([]);
    expect(file.namespace).toBe("example");
    expect(file.text).toBe(
      `import "pe"\n${rule("a")}\nrule b { meta: author = "Bo" condition: pe.is_pe }\n`,
    );
  });

  test("fails when a rule is left out by hand that doesn't exist", () => {
    const input = packInput(rule("a"), { exclusions: { "example/gone": "too slow" } });
    expect(() => buildPack(input)).toThrow("example/gone");
  });
});

describe("grades", () => {
  const { familiesWithoutRules } = packInput("");
  const { lumma: _, ...otherFamilies } = familiesWithoutRules;
  const lumma = parseGrades('{ "example/a": { "grade": "malicious", "family": "lumma" } }');

  test("reach the catalog", () => {
    const input = packInput(rule("a"), { grades: lumma, familiesWithoutRules: otherFamilies });
    expect(buildPack(input).catalog.rules["example/a"]).toMatchObject({
      grade: "malicious",
      family: "lumma",
    });
  });

  test("fail for a rule that isn't in the pack", () => {
    const input = packInput(rule("b"), { grades: lumma, familiesWithoutRules: otherFamilies });
    expect(() => buildPack(input)).toThrow("example/a is graded but isn't in the pack");
  });

  test("fail for a rule the compiler rejects", () => {
    const input = packInput(rule("a"), {
      grades: lumma,
      familiesWithoutRules: otherFamilies,
      compile: rejecting("a"),
    });
    expect(() => buildPack(input)).toThrow("The compiler rejected graded rules");
  });

  test("fail when a family has neither a rule nor a reason, or both", () => {
    const missing = packInput(rule("a"), { familiesWithoutRules: otherFamilies });
    expect(() => buildPack(missing)).toThrow("lumma has no graded rule");
    const both = packInput(rule("a"), { grades: lumma });
    expect(() => buildPack(both)).toThrow("lumma has graded rules and an entry");
  });

  test("need a known family, and a malicious grade needs one at all", () => {
    expect(() => parseGrades('{ "example/a": { "grade": "malicious" } }')).toThrow();
    expect(() =>
      parseGrades('{ "example/a": { "grade": "suspicious", "family": "lumna" } }'),
    ).toThrow();
    expect(() => parseFamiliesWithoutRules('{ "lumna": "no rule" }')).toThrow();
  });
});
