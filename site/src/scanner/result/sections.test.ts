import { describe, expect, test } from "vitest";
import { buildReport, type ScenarioName, scenarios } from "../../../../tests/reports.ts";
import { hexNumber } from "./file-words.ts";
import { cellText, screenCode } from "./screen-text.ts";
import type { Block, Section } from "./section.ts";
import { fileFacts, sectionsOf } from "./sections.ts";

const always = ["fingerprints", "file"];
const program = ["header", "sections", "signature", "imports"];

const sectionsIn = (scenario: ScenarioName) =>
  sectionsOf({ hashes: {}, report: scenarios[scenario]() });
const idsOf = (sections: Section[]) => sections.map(({ id }) => id);

const contents: [ScenarioName, string[], string[]][] = [
  ["stealer", [...always, "behaviors", "rules", ...program, "indicators", "strings"], ["macros"]],
  ["macroDocument", [...always, "behaviors", "document", "macros"], ["rules", ...program]],
  ["remoteTemplate", [...always, "document", "links"], ["macros", ...program]],
  ["activePdf", [...always, "pdf", "actions"], ["document", "links", ...program]],
  ["layeredScript", [...always, "layers"], ["document", ...program]],
  ["lockedDocument", [...always, "document"], ["macros", "rules", "strings"]],
];

function wordsIn(block: Block): string[] {
  switch (block.kind) {
    case "table":
      return block
        .find("", "")
        .page(0, 200)
        .flat()
        .map((cell) => cellText(cell));
    case "facts":
      return block.facts.map(({ value }) => cellText(value));
    case "code":
      return block.listings.flatMap(({ source }) => source.split("\n").map(screenCode));
    default:
      return [];
  }
}

describe("sectionsOf", () => {
  test.each(contents)("%s shows only what it holds", (scenario, present, absent) => {
    const ids = idsOf(sectionsIn(scenario));
    expect(ids).toEqual(expect.arrayContaining(present));
    expect(ids.filter((id) => absent.includes(id))).toEqual([]);
    expect(new Set(ids).size).toBe(ids.length);
  });

  test("a program without extras has no empty sections", () => {
    const report = scenarios.signedProgram();
    if (!report.pe) throw new Error("the scenario holds no program");
    const bare = { ...report.pe, versionInfo: [], richHeader: [], exports: [], resources: [] };
    const ids = idsOf(sectionsOf({ hashes: {}, report: { ...report, pe: bare } }));
    expect(ids).toEqual([...always, ...program, "strings"]);
  });

  test("lists that were cut off say so", () => {
    const { pe, ...report } = scenarios.stealer();
    if (!pe) throw new Error("the scenario holds no program");
    const notesOf = (cut: boolean) =>
      sectionsOf({
        hashes: {},
        report: {
          ...report,
          pe: {
            ...pe,
            exports: ["Start", "Stop"],
            exportsTruncated: cut,
            versionInfo: [{ name: "CompanyName", value: "Example" }],
            versionInfoTruncated: cut,
          },
        },
      })
        .filter(({ id }) => id === "exports" || id === "version")
        .flatMap(({ blocks }) => blocks)
        .flatMap((block) =>
          "note" in block ? block.note : block.kind === "text" ? block.text : [],
        )
        .filter((note) => note?.startsWith("We keep"));
    expect(notesOf(true)).toEqual([
      "We keep the first 2 exports. This file holds more.",
      "We keep the first 1 entries. This file holds more.",
    ]);
    expect(notesOf(false)).toEqual([]);
  });

  test("a resource that only exists in memory shows no place in the file", () => {
    const { pe, ...report } = scenarios.stealer();
    if (!pe) throw new Error("the scenario holds no program");
    const resource = {
      kind: "icon",
      name: "1",
      language: 0,
      offset: 0,
      size: 5,
      onlyInMemory: true,
    };
    const [resources] = sectionsOf({
      hashes: {},
      report: { ...report, pe: { ...pe, resources: [resource] } },
    }).filter(({ id }) => id === "resources");
    expect(resources?.blocks.flatMap(wordsIn)).toContain("Unpacked only in memory");
  });

  test("a fingerprint alone gives one section", () => {
    expect(idsOf(sectionsOf({ hashes: { md5: "a".repeat(32) } }))).toEqual(["fingerprints"]);
  });

  test.each(Object.keys(scenarios) as ScenarioName[])("%s holds no working address", (scenario) => {
    const words = sectionsIn(scenario).flatMap(({ blocks }) => blocks.flatMap(wordsIn));
    expect(words.filter((word) => /\b(https?|ftp):\/\//i.test(word))).toEqual([]);
  });

  test("a report on a document and a PDF gives every section its own name", () => {
    const { office } = scenarios.macroDocument();
    const { pdf } = scenarios.activePdf();
    if (!office || !pdf) throw new Error("the scenarios hold no document");
    const inside = [{ name: "a.exe", size: 1, format: "exe" as const }];
    const report = buildReport({
      office: { ...office, embedded: inside },
      pdf: { ...pdf, embedded: inside },
    });
    const ids = idsOf(sectionsOf({ hashes: {}, report }));
    expect(new Set(ids).size).toBe(ids.length);
  });

  test("names that the file chose never hold a working address", () => {
    const address = "http://45.9.148.3/a.php";
    const { office } = scenarios.macroDocument();
    const { pdf } = scenarios.activePdf();
    const { pe } = scenarios.stealer();
    if (!office || !pdf || !pe) throw new Error("the scenarios are incomplete");
    const embedded = [{ name: address, size: 1, format: "exe" as const }];
    const words = sectionsOf({
      hashes: {},
      report: buildReport({
        parts: [{ name: address, format: "exe", size: 1, sha256: "a".repeat(64) }],
        indicators: [{ kind: "file-path", value: "a", origin: address }],
        strings: { total: 1, kept: [{ origin: address, offset: 0, encoding: "ascii", text: "a" }] },
        office: {
          ...office,
          embedded,
          links: [{ kind: "other", origin: address, target: "a" }],
          dde: [{ origin: address, command: "a" }],
        },
        pdf: {
          ...pdf,
          embedded,
          actions: [{ object: address, trigger: address, action: address, target: "a" }],
        },
        pe: {
          ...pe,
          sections: pe.sections.map((section) => ({ ...section, name: address })),
          imports: [{ library: address, delayed: false, functions: [address, "45.9.148.3"] }],
          exports: [address],
          resources: [{ kind: address, name: address, language: 1, offset: 1, size: 1 }],
        },
      }),
    })
      .flatMap(({ blocks }) => blocks.flatMap(wordsIn))
      .filter((word) => /https?:\/\/|45\.9\./.test(word));
    expect(words).toEqual([]);
  });

  test("text says which part of the file it comes from", () => {
    const kept = [{ origin: "macro", offset: 0, encoding: "ascii" as const, text: "a" }];
    const [strings] = sectionsOf({
      hashes: {},
      report: buildReport({ strings: { total: 1, kept } }),
    }).filter(({ id }) => id === "strings");
    expect(strings?.blocks.flatMap(wordsIn)).toContain("macro");
  });

  test("a locked document says that looking inside stopped at the password", () => {
    const facts = fileFacts({ hashes: {}, report: scenarios.lockedDocument() });
    expect(facts).toContainEqual({
      label: "Looking inside",
      value: "Stopped, locked with a password",
    });
    expect(facts.filter(({ label }) => label === "Limit")).toEqual([]);
  });

  test("a number too big to be exact says so", () => {
    expect(hexNumber(0x1_4000_0000)).toBe("0x140000000");
    expect(hexNumber(0xffff_f800_0000_0000)).toMatch(/^about 0x/);
  });

  test("a stopped scan says which steps didn't finish", () => {
    const file = sectionsIn("stoppedScan").find(({ id }) => id === "file");
    expect(file?.blocks.flatMap(wordsIn)).toContain("Stopped, out of time");
  });
});
