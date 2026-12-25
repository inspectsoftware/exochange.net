import { describe, expect, test } from "vitest";
import type { LookupResponse } from "../../../shared/contract.ts";
import type { Indicator } from "../../../shared/report.ts";
import { buildReport, withRule } from "../../../tests/reports.ts";
import { emptyReport, exportOf, scenarios, verdictOf } from "../../../tests/sample-exports.ts";
import { decide, type GradedRules, type LookupOutcome } from "../verdict/index.ts";
import { toStix } from "./stix.ts";

type Scenario = Parameters<typeof exportOf>[0];

type Bundled = {
  type: string;
  id: string;
  created?: string;
  name?: string;
  abstract?: string;
  pattern?: string;
  content?: string;
  confidence?: number;
  indicator_types?: string[];
  object_refs?: string[];
  contains_refs?: string[];
  hashes?: Record<string, string>;
  relationship_type?: string;
  source_ref?: string;
  target_ref?: string;
  external_references?: { source_name: string; external_id: string; url?: string }[];
};

const objectsOf = async (scenario: Scenario): Promise<Bundled[]> =>
  JSON.parse(await toStix(exportOf(scenario))).objects;

const only = (objects: Bundled[], type: string) => objects.filter((object) => object.type === type);

const observing = async (indicator: Indicator) => {
  const objects = await objectsOf({
    report: { ...emptyReport, indicators: [indicator] },
    verdict: verdictOf("suspicious"),
  });
  const [, found] = only(objects, "indicator");
  return { pattern: found?.pattern, note: noteIn(objects, "Values left out") };
};

const noteIn = (objects: Bundled[], abstract: string) =>
  only(objects, "note").find((note) => note.abstract === abstract)?.content;

describe("every bundle", () => {
  test.each(Object.entries(scenarios))(
    "%s refers only to its own objects",
    async (_name, scenario) => {
      const objects = await objectsOf(scenario);
      const ids = new Set(objects.map(({ id }) => id));
      const references = objects.flatMap((object) => [
        ...(object.object_refs ?? []),
        ...(object.contains_refs ?? []),
        ...[object.source_ref, object.target_ref].filter((id) => id !== undefined),
      ]);
      expect(ids.size).toBe(objects.length);
      expect(references.filter((id) => !ids.has(id))).toEqual([]);
    },
  );

  test("uses the scan time in UTC with milliseconds", async () => {
    const [observed] = only(await objectsOf(scenarios["no known threats"]), "observed-data");
    expect(observed?.created).toBe("2026-12-22T10:11:12.345Z");
  });
});

describe("identifiers", () => {
  test.each<[Indicator, string]>([
    [
      { kind: "registry-key", value: String.raw`HKLM\System\Foo\Bar` },
      "windows-registry-key--1884b770-b679-522a-a9c7-45fadaaec7bb",
    ],
    [{ kind: "ipv4", value: "198.51.100.3" }, "ipv4-addr--28bb3599-77cd-5a82-a950-b5bc3caf07c4"],
    [{ kind: "domain", value: "example.com" }, "domain-name--bedb4899-d24b-5401-bc86-8f6b4cc18ec7"],
  ])("%j has the identifier the OASIS stix2 library gives it", async (indicator, id) => {
    const objects = await objectsOf({
      report: { ...emptyReport, indicators: [indicator] },
      verdict: verdictOf("no-known-threats"),
    });
    expect(objects.map((object) => object.id)).toContain(id);
  });
});

describe("the scanned file", () => {
  test("has the identifier the OASIS stix2 library gives it", async () => {
    const [file] = only(await objectsOf(scenarios["no known threats"]), "file");
    expect(file?.id).toBe("file--5288562e-d640-5129-9962-8b3f7a924970");
  });

  test("carries every hash in the form the specification expects", async () => {
    const [file] = only(await objectsOf(scenarios["no known threats"]), "file");
    expect(file?.name).toBe("setup.exe");
    expect(Object.keys(file?.hashes ?? {})).toEqual(["MD5", "SHA-1", "SHA-256", "SSDEEP", "TLSH"]);
    expect(file?.hashes?.TLSH).toMatch(/^[0-9a-f]{70}$/i);
  });

  test("leaves out fuzzy hashes that are malformed", async () => {
    const [file] = only(await objectsOf(scenarios["hostile text"]), "file");
    expect(Object.keys(file?.hashes ?? {})).toEqual(["MD5", "SHA-1", "SHA-256"]);
  });
});

describe("what the verdict allows", () => {
  test.each([
    ["no known threats", scenarios["no known threats"]],
    ["partial scan", scenarios["partial scan"]],
    ["empty report", scenarios["empty report"]],
    ["harmless test file", scenarios["harmless test file"]],
  ])("%s accuses nothing", async (_name, scenario) => {
    const objects = await objectsOf(scenario);
    for (const type of ["indicator", "malware", "attack-pattern", "relationship"]) {
      expect(only(objects, type)).toEqual([]);
    }
    expect(only(objects, "observed-data")).toHaveLength(1);
  });

  test.each([
    ["malicious, one family", ["Lumma"]],
    ["malicious, two families", []],
    ["malicious, family without a page", []],
    ["suspicious although a family rule matched", []],
  ] as const)("%s names %j", async (name, families) => {
    const malware = only(await objectsOf(scenarios[name]), "malware");
    expect(malware.map((family) => family.name)).toEqual(families);
  });

  describe("the family is the one the page names", () => {
    const graded: GradedRules = {
      "example/Listed_Lumma": { grade: "malicious", family: "lumma" },
      "example/Listed_Remcos": { grade: "malicious", family: "remcos" },
    };
    const listedAs = (rule: string): LookupResponse => ({
      yaraify: { status: "listed", clamav: [], rules: [rule] },
      circl: { status: "not-listed" },
      bazaar: { status: "disabled" },
    });

    test.each<[string, Scenario["report"], LookupOutcome, string[]]>([
      ["only the list names it", buildReport(), listedAs("Listed_Lumma"), ["Lumma"]],
      [
        "file and list disagree",
        withRule(buildReport(), { family: "lumma" }),
        listedAs("Listed_Remcos"),
        [],
      ],
      ["only the file names it", withRule(buildReport(), { family: "lumma" }), "busy", ["Lumma"]],
    ])("%s", async (_name, report, lookup, names) => {
      const verdict = decide({ report }, lookup, graded);
      const malware = only(await objectsOf({ report, verdict, lookup }), "malware");
      expect(malware.map(({ name }) => name)).toEqual(names);
      expect(verdict.summary.includes("Lumma")).toBe(names.length > 0);
    });
  });

  test.each([
    ["malicious, one family", "malicious-activity", 70],
    ["suspicious although a family rule matched", "anomalous-activity", 50],
  ] as const)("%s rates the file, not the values found in it", async (name, type, confidence) => {
    const [file, ...values] = only(await objectsOf(scenarios[name]), "indicator");
    expect(file).toMatchObject({ indicator_types: [type], confidence });
    expect(values).toHaveLength(9);
    for (const value of values) {
      expect(value).toMatchObject({ indicator_types: ["unknown"], confidence: 15 });
    }
  });

  test("names each counting rule once, with its author and address", async () => {
    const [once, twice, loose, ungraded] = [
      { name: "One", key: "a/One" },
      { name: "One", key: "a/One", part: "macro" },
      { name: "Two", key: "a/Two", grade: "suspicious" as const },
      { name: "Three", key: "a/Three", grade: "ungraded" as const },
    ];
    const report = [once, twice, loose, ungraded].reduce(withRule, buildReport());
    const verdict = verdictOf("malicious");
    const [file] = only(await objectsOf({ report, verdict }), "indicator");
    expect(file?.external_references?.map(({ external_id }) => external_id)).toEqual([
      "One",
      "Two",
    ]);
    expect(file?.external_references?.[0]).toEqual({
      source_name: report.rules[0]?.source,
      external_id: "One",
      description: `YARA rule by ${report.rules[0]?.author}, ${report.rules[0]?.licence}`,
      url: report.rules[0]?.url,
    });
  });

  test("links techniques by their ATT&CK number", async () => {
    const techniques = only(await objectsOf(scenarios["malicious, one family"]), "attack-pattern");
    expect(techniques.flatMap((technique) => technique.external_references)).toEqual([
      { source_name: "mitre-attack", external_id: "T1055" },
      { source_name: "mitre-attack", external_id: "T1685" },
    ]);
  });
});

describe("patterns", () => {
  test.each<[Indicator["kind"], string, string]>([
    ["url", "http://a.example/x'y", String.raw`[url:value = 'http://a.example/x\'y']`],
    ["url", "http://a.example/x y", "[url:value = 'http://a.example/x%20y']"],
    ["domain", "пример.рф", "[domain-name:value = 'пример.рф']"],
    ["ipv6", "2001:DB8:0:0::1", "[ipv6-addr:value = '2001:db8::1']"],
    ["email", "a@b.example", "[email-addr:value = 'a@b.example']"],
    [
      "file-path",
      String.raw`C:\it's\a.exe`,
      String.raw`[file:name = 'a.exe' AND file:parent_directory_ref.path = 'C:\\it\'s']`,
    ],
    [
      "file-path",
      String.raw`C:\a.exe`,
      String.raw`[file:name = 'a.exe' AND file:parent_directory_ref.path = 'C:\\']`,
    ],
    ["file-path", "a.exe", "[file:name = 'a.exe']"],
    ["file-path", "/tmp/x/", "[directory:path = '/tmp/x']"],
    [
      "registry-key",
      String.raw`HKCU:\Software\X`,
      String.raw`[windows-registry-key:key = 'HKEY_CURRENT_USER\\Software\\X']`,
    ],
  ])("%s %s", async (kind, value, pattern) => {
    expect((await observing({ kind, value })).pattern).toBe(pattern);
  });

  test.each<[Indicator["kind"], string]>([
    ["url", "not a url"],
    ["domain", "a..b"],
    ["ipv4", "999.1.1.1"],
    ["ipv6", "12:30:45"],
    ["email", '"a b"@evil.example'],
    ["file-path", ""],
    ["registry-key", String.raw`Software\Microsoft`],
    ["wallet", "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"],
  ])("leaves out %s %j and says so", async (kind, value) => {
    const { pattern, note } = await observing({ kind, value });
    expect(pattern).toBeUndefined();
    expect(note).toContain(`${kind}: 1`);
  });
});

describe("notes", () => {
  test("a partial scan names what did not finish", async () => {
    expect(noteIn(await objectsOf(scenarios["partial scan"]), "Partial scan")).toBe(
      "This scan is partial, so harmful content may have been missed. Not finished: Looking inside (failed), Comparing with malware rules (stopped, out of time), Collecting text and addresses (not started). Limits: Locked with a password. The JSON report lists the details.",
    );
  });

  test("a crash and lists that weren't checked are named", async () => {
    const report = buildReport();
    const verdict = decide({ report }, "skipped", {}, "failed");
    const objects = await objectsOf({ report, verdict, lookup: "skipped", problem: "failed" });
    expect(noteIn(objects, "Partial scan")).toContain("harmful content may have been missed");
    expect(noteIn(objects, "Result")).toContain("Our scanner crashed on this file");
    expect(noteIn(objects, "Result")).toContain("We didn't check the known-malware lists.");
  });

  test("a bundle with values from the file says they are live", async () => {
    const objects = await objectsOf(scenarios["no known threats"]);
    expect(noteIn(objects, "Live values")).toMatch(/real and live.*Do not click/);
  });

  test("a finished scan without values has only its result as a note", async () => {
    const finished = await objectsOf({
      report: emptyReport,
      verdict: verdictOf("no-known-threats"),
    });
    expect(only(finished, "note").map(({ abstract }) => abstract)).toEqual(["Result"]);
  });
});
