import { expect, test } from "vitest";
import { parseCredits } from "./credits.ts";
import { readDetection } from "./detection.ts";

const sources = parseCredits([
  {
    id: "signature-base",
    name: "Signature Base",
    url: "https://example.org/signature-base",
    licence: "DRL-1.1",
    commit: "0".repeat(40),
    rules: 2,
    authors: ["A. Author"],
  },
]);

const detectionOf = readDetection({
  grades: {
    "signature-base/Lumma_Loader": { grade: "malicious", family: "lumma" },
    "elsewhere/Lumma_Strings": { grade: "suspicious", family: "lumma" },
    "signature-base/Generic_Packer": { grade: "suspicious" },
  },
  families: { stealc: "No public rule names this family alone." },
  catalog: {
    rules: { "signature-base/Lumma_Loader": { url: "https://example.org/rules/lumma.yar#L7" } },
  },
  sources,
});

test("a family lists its own rules with who wrote them", () => {
  expect(detectionOf("lumma")).toEqual({
    rules: [
      {
        name: "Lumma_Loader",
        grade: "malicious",
        source: "Signature Base",
        url: "https://example.org/rules/lumma.yar#L7",
      },
      { name: "Lumma_Strings", grade: "suspicious", source: "elsewhere" },
    ],
  });
});

test("without a catalog a rule links to its collection", () => {
  const grades = { "signature-base/Lumma_Loader": { grade: "malicious", family: "lumma" } };
  expect(readDetection({ grades, sources })("lumma").rules).toMatchObject([
    { url: "https://example.org/signature-base" },
  ]);
});

test("a rule address must be reachable over https", () => {
  const catalog = { rules: { "a/B": { url: "javascript:alert(1)" } } };
  expect(() => readDetection({ catalog, sources: [] })).toThrow();
});

test("a family without a rule says why", () => {
  expect(detectionOf("stealc")).toEqual({
    rules: [],
    missingBecause: "No public rule names this family alone.",
  });
});

test("before the rule files exist every family has no rule", () => {
  expect(readDetection({ sources: [] })("lumma")).toEqual({ rules: [] });
});

test.each([
  ["an unknown family", { "a/B": { grade: "malicious", family: "nothing" } }],
  ["an unknown grade", { "a/B": { grade: "certain", family: "lumma" } }],
])("%s stops the build", (_what, grades) => {
  expect(() => readDetection({ grades, sources: [] })).toThrow();
});

test("a source must be reachable over https", () => {
  expect(() => parseCredits([{ ...sources[0], url: "javascript:alert(1)" }])).toThrow();
});
