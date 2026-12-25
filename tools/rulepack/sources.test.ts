import { describe, expect, test } from "vitest";
import { source } from "./samples.ts";
import { isWantedFile, parseSources } from "./sources.ts";

const withChange = (change: object) => JSON.stringify({ example: { ...source, ...change } });

describe("parseSources", () => {
  test("accepts a complete source", () => {
    expect(parseSources(withChange({}))).toEqual({ example: source });
  });

  test.each([
    ["a licence that isn't on the allowlist", { licence: "CC-BY-NC-4.0" }],
    ["no licence", { licence: undefined }],
    ["a branch instead of a commit", { commit: "main" }],
    ["a short digest", { digest: "abc" }],
    ["an address without encryption", { repository: "http://example.test/rules" }],
    ["no reason to allow it", { allowedBecause: " " }],
    ["a misspelt field", { licenseFile: "LICENSE" }],
  ])("refuses a source with %s", (_, change) => {
    expect(() => parseSources(withChange(change))).toThrow();
  });
});

describe("isWantedFile", () => {
  test("follows the include and exclude patterns and keeps the licence", () => {
    const wanted = ["LICENSE", "README.md", "yara/a.yar", "yara/deep/b.yar", "yara/skipped.yar"];
    expect(wanted.filter((path) => isWantedFile(source, path))).toEqual([
      "LICENSE",
      "yara/a.yar",
      "yara/deep/b.yar",
    ]);
  });
});
