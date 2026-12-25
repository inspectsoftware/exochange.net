import { createHash } from "node:crypto";
import { describe, expect, test } from "vitest";
import type { LookupResponse } from "../../../shared/contract.ts";
import { type FamilySlug, families, familySlugs, guideFor } from "../../../shared/families.ts";
import {
  type EngineSignal,
  fileFormats,
  type Report,
  report as reportShape,
} from "../../../shared/report.ts";
import {
  buildReport,
  fact,
  fileOf,
  type ScenarioName,
  scenarios,
  withRule,
  withSignal,
} from "../../../tests/reports.ts";
import {
  decide,
  type GradedRules,
  type LookupOutcome,
  type Problem,
  type Result,
} from "./index.ts";

const SHARED_MACHINE_TIMEOUT = 30_000;

const graded: GradedRules = {
  "example/Graded_Lumma": { grade: "malicious", family: "lumma" },
  "example/Graded_Remcos": { grade: "malicious", family: "remcos" },
  "example/Graded_Nameless": { grade: "malicious" },
  "example/Graded_Odd": { grade: "suspicious" },
  "example/Agreed": { grade: "malicious", family: "lumma" },
  "other/Agreed": { grade: "malicious", family: "lumma" },
  "example/Two_Families": { grade: "malicious", family: "lumma" },
  "other/Two_Families": { grade: "malicious", family: "remcos" },
  "example/Two_Grades": { grade: "malicious", family: "lumma" },
  "other/Two_Grades": { grade: "suspicious" },
};
const everyPage: ReadonlySet<FamilySlug> = new Set(familySlugs);
const hash = "ab".repeat(32);

type Yaraify = LookupResponse["yaraify"];
type Circl = LookupResponse["circl"];
const notListed = { status: "not-listed" } as const;
const answer = (yaraify: Yaraify, circl: Circl = notListed): LookupResponse => ({
  yaraify,
  circl,
  bazaar: { status: "disabled" },
});
const seen = (found: { clamav?: string[]; rules?: string[] } = {}): Yaraify => ({
  status: "listed",
  clamav: found.clamav ?? [],
  rules: found.rules ?? [],
});
const published: Circl = { status: "listed", fileName: "tool.exe", source: "NSRL", trust: 50 };
const unknown = answer(notListed);
const signalsOf = (result: Result) => result.reasons.map(({ signal }) => signal);
const notesOf = ({ notes }: Result) => notes.map(({ text }) => text);
const stepsOf = ({ steps }: Result) => steps.map(({ text }) => text);
const textOf = (result: Result) =>
  [result.title, result.summary, ...notesOf(result), ...stepsOf(result)].join(" ");

describe("scenarios", () => {
  test.each(Object.entries(scenarios))("%s is a valid report", (_name, scenario) => {
    expect(() => reportShape.parse(scenario())).not.toThrow();
  });

  test.each<[ScenarioName, Result["level"], EngineSignal[]]>([
    ["stealer", "malicious", ["rule-malicious", "unsigned", "code-injection", "stored-secrets"]],
    ["macroDocument", "suspicious", ["macro-autorun"]],
    ["remoteTemplate", "suspicious", ["remote-content"]],
    ["activePdf", "suspicious", ["pdf-active"]],
    ["layeredScript", "suspicious", ["script-dropper"]],
    ["signedProgram", "no-known-threats", []],
    ["packedProgram", "no-known-threats", ["packed", "unsigned"]],
    ["lockedDocument", "not-analyzed", []],
    ["archive", "not-analyzed", []],
    ["stoppedScan", "not-analyzed", ["unsigned"]],
    ["manyStrings", "no-known-threats", []],
    [
      "hostileNames",
      "malicious",
      ["rule-malicious", "disguised-name", "macro-autorun", "remote-content", "embedded-program"],
    ],
  ])("%s is %s", (name, level, signals) => {
    const result = decide({ report: scenarios[name]() }, unknown, graded);
    expect(result.level).toBe(level);
    expect(signalsOf(result)).toEqual(signals);
  });
});

describe("truth table over reports and lookups", () => {
  const strong: EngineSignal[][] = [[], ["macro-autorun"], ["rule-suspicious", "pdf-active"]];
  const weak: EngineSignal[] = [
    "packed",
    "unsigned",
    "code-injection",
    "stored-secrets",
    "analysis-evasion",
  ];
  const lookups: { lookup: LookupOutcome; k3: boolean; h2: boolean; p1: boolean }[] = [
    ...(["skipped", "busy", "unavailable"] as const).map((lookup) => ({
      lookup,
      k3: false,
      h2: false,
      p1: false,
    })),
    ...(
      [
        [notListed, false, false],
        [{ status: "unavailable" }, false, false],
        [{ status: "disabled" }, false, false],
        [seen(), false, false],
        [
          seen({ rules: ["Graded_Odd", "Somebody_Elses"], clamav: ["PUA.Win.Tool-1"] }),
          false,
          false,
        ],
        [seen({ rules: ["Graded_Lumma"] }), true, false],
        [seen({ clamav: ["Win.Trojan.Test-1"] }), false, true],
        [seen({ rules: ["Graded_Nameless"], clamav: ["Win.Trojan.Test-1"] }), true, true],
      ] satisfies [Yaraify, boolean, boolean][]
    ).flatMap(([yaraify, k3, h2]) =>
      ([notListed, { status: "unavailable" }, published] satisfies Circl[]).map((circl) => ({
        lookup: answer(yaraify, circl),
        k3,
        h2,
        p1: circl.status === "listed",
      })),
    ),
  ];
  const unfinished: Partial<Report>[] = [
    { stages: { type: "done", structure: "done", rules: "timed-out", strings: "waiting" } },
    { stages: { type: "done", structure: "done", rules: "failed", strings: "done" } },
    { stages: { type: "done", structure: "failed", rules: "done", strings: "done" } },
    { gaps: ["encrypted"] },
    { gaps: ["damaged", "unpacking-stopped"] },
    { file: fileOf("zip", "a.zip"), gaps: ["unsupported"] },
  ];
  const problems: (Problem | undefined)[] = [undefined, "timed-out", "failed"];

  test(
    "signals decide in the plan's order whatever the lookup and the scan did",
    () => {
      const wrong: unknown[] = [];
      let checked = 0;
      for (const changes of [{}, ...unfinished]) {
        for (const k2 of [false, true]) {
          for (const signs of strong) {
            for (const weakCount of [0, 2, 3, 5]) {
              const base = k2 ? withRule(buildReport(changes)) : buildReport(changes);
              const report = [...signs, ...weak.slice(0, weakCount)].reduce(
                (made, id) => withSignal(made, id, fact("Sign", id)),
                base,
              );
              for (const problem of problems) {
                for (const { lookup, k3, h2, p1 } of lookups) {
                  const { level } = decide({ report }, lookup, graded, problem);
                  const complete = Object.keys(changes).length === 0 && problem === undefined;
                  let expected: Result["level"] = "no-known-threats";
                  if (!complete) expected = "not-analyzed";
                  if (weakCount >= 3 && !p1) expected = "suspicious";
                  if (signs.length > 0 || h2) expected = "suspicious";
                  if (k2 || k3) expected = p1 ? "suspicious" : "malicious";
                  checked++;
                  if (level !== expected) {
                    wrong.push({ changes, k2, signs, weakCount, problem, lookup, level, expected });
                  }
                }
              }
            }
          }
        }
      }
      expect(wrong.slice(0, 5)).toEqual([]);
      expect(checked).toBe(27 * 2 * 3 * 4 * 7 * 3);
    },
    SHARED_MACHINE_TIMEOUT,
  );

  test(
    "no known threats needs a finished scan of a type we can look inside",
    () => {
      const states = ["waiting", "done", "skipped", "failed", "timed-out"] as const;
      const gaps = ["unsupported", "encrypted", "damaged", "unpacking-stopped"] as const;
      const wrong: unknown[] = [];
      for (const type of states) {
        for (const structure of states) {
          for (const rules of states) {
            for (const strings of states) {
              for (let mask = 0; mask < 2 ** gaps.length; mask++) {
                const found = gaps.filter((_, index) => mask & (1 << index));
                const stages = { type, structure, rules, strings };
                const { level } = decide(
                  { report: buildReport({ stages, gaps: found }) },
                  unknown,
                  graded,
                );
                const complete =
                  [type, structure, rules].every((state) => state === "done") &&
                  (strings === "done" || strings === "skipped") &&
                  found.length === 0;
                if (level !== (complete ? "no-known-threats" : "not-analyzed"))
                  wrong.push({ stages, found, level });
              }
            }
          }
        }
      }
      expect(wrong.slice(0, 5)).toEqual([]);
    },
    SHARED_MACHINE_TIMEOUT,
  );

  test.each(fileFormats)("a finished %s scan without a gap", (format) => {
    const { level } = decide(
      { report: buildReport({ file: fileOf(format, "file") }) },
      unknown,
      graded,
    );
    const looksInside = [
      "exe",
      "dll",
      "driver",
      "powershell",
      "javascript",
      "vbscript",
      "batch",
      "ooxml",
      "ole",
      "pdf",
    ].includes(format);
    expect(level).toBe(looksInside ? "no-known-threats" : "not-analyzed");
  });
});

describe("only a fingerprint", () => {
  test.each<[string, LookupOutcome, Result["level"], RegExp]>([
    ["unknown", unknown, "not-analyzed", /This fingerprint isn't on our lists/],
    ["not looked up", "busy", "not-analyzed", /couldn't look up this fingerprint/],
    [
      "YARAify off",
      answer({ status: "disabled" }),
      "not-analyzed",
      /couldn't look up this fingerprint/,
    ],
    ["seen", answer(seen()), "not-analyzed", /only its fingerprint/],
    ["published", answer(notListed, published), "not-analyzed", /only its fingerprint/],
    [
      "flagged",
      answer(seen({ clamav: ["Win.Trojan.Test-1"] })),
      "suspicious",
      /antivirus program calls this exact file malware/,
    ],
    ["ruled", answer(seen({ rules: ["Graded_Lumma"] })), "malicious", /Lumma/],
  ])("%s", (_name, lookup, level, summary) => {
    const result = decide({ hash }, lookup, graded);
    expect(result.level).toBe(level);
    expect(result.summary).toMatch(summary);
    expect(result.steps.some(({ text }) => /check the file itself/.test(text))).toBe(
      level === "not-analyzed",
    );
  });
});

describe("the reason an answer is missing", () => {
  test.each<[Problem, RegExp]>([
    ["empty", /This file is empty/],
    ["too-large", /over 2 GB/],
    ["unreadable", /We couldn't read this file\. Try again\./],
    ["unsupported", /This browser can't run our scanner/],
    ["still-loading", /The scanner is still loading\. Try again in a moment\./],
    ["timed-out", /more than a minute/],
    ["failed", /crashed/],
    ["engine-not-loaded", /didn't load/],
    ["too-big-to-look-inside", /too big/],
  ])("%s", (problem, summary) => {
    const result = decide({}, "skipped", graded, problem);
    expect(result).toMatchObject({ level: "not-analyzed", title: "Couldn't analyze" });
    expect(result.summary).toMatch(summary);
    expect(notesOf(result)).toContain("We didn't check the known-malware lists.");
  });

  test.each<[string, Partial<Report>, RegExp]>([
    [
      "locked document",
      { file: fileOf("ooxml", "a.docx"), gaps: ["encrypted"] },
      /locked with a password/,
    ],
    [
      "locked archive",
      { file: fileOf("zip", "a.zip"), gaps: ["encrypted", "unsupported"] },
      /archive.*locked with a password/,
    ],
    ["archive", { file: fileOf("rar", "a.rar"), gaps: ["unsupported"] }, /holds other files/],
    ["installer", { file: fileOf("msi", "a.msi"), gaps: ["unsupported"] }, /installer/],
    ["RTF", { file: fileOf("rtf", "a.rtf"), gaps: ["unsupported"] }, /RTF/],
    ["shortcut", { file: fileOf("shortcut", "a.lnk"), gaps: ["unsupported"] }, /shortcut/],
    ["web page", { file: fileOf("html", "a.hta"), gaps: ["unsupported"] }, /web page/],
    [
      "Word file with an archive inside",
      { file: fileOf("ooxml", "a.docx"), gaps: ["unsupported"] },
      /holds another file/,
    ],
    [
      "PDF with an archive inside",
      { file: fileOf("pdf", "a.pdf"), gaps: ["unsupported"] },
      /holds another file/,
    ],
    ["other type", { file: fileOf("elf", "a"), gaps: ["unsupported"] }, /type of file/],
    ["damaged", { gaps: ["damaged"] }, /damaged/],
    ["bomb", { gaps: ["unpacking-stopped"] }, /far more than we can check/],
  ])("%s", (_name, changes, summary) => {
    const result = decide({ report: buildReport(changes) }, unknown, graded);
    expect(result.level).toBe("not-analyzed");
    expect(result.summary).toMatch(summary);
  });

  test.each(["zip", "rar", "seven-zip", "iso"] as const)("%s: unpack without opening", (format) => {
    const report = buildReport({ file: fileOf(format, "a"), gaps: ["unsupported"] });
    expect(textOf(decide({ report }, unknown, graded))).toContain(
      "Unpack it and scan what's inside, without opening it.",
    );
  });

  test("a verdict from an unfinished scan says what is missing", () => {
    const report = withRule(buildReport({ file: fileOf("zip", "a.zip"), gaps: ["unsupported"] }));
    const result = decide({ report }, unknown, graded);
    expect(result.level).toBe("malicious");
    expect(notesOf(result)[0]).toMatch(/holds other files/);
  });

  test("a locked file with a warning sign keeps its password warning", () => {
    const locked = buildReport({ file: fileOf("zip", "a.zip"), gaps: ["encrypted"] });
    const report = withSignal(locked, "rule-suspicious", fact("Sign", "x"));
    const result = decide({ report }, unknown, graded);
    expect(result.level).toBe("suspicious");
    expect(result.steps).toContainEqual({
      when: "not-opened",
      text: expect.stringContaining("password came in the same message"),
    });
  });

  test("advice for a scanner that is still loading keeps what it loaded", () => {
    const result = decide({}, "skipped", graded, "still-loading");
    expect(stepsOf(result).join(" ")).not.toMatch(/reload/i);
  });

  test.each(["too-large", "too-big-to-look-inside", "unsupported"] as const)(
    "%s ends with something people can do",
    (problem) => {
      const [first] = decide({}, "skipped", graded, problem).steps;
      expect(first?.when).toBe("to-check");
      expect(textOf(decide({}, "skipped", graded, problem))).toMatch(
        problem === "unsupported" ? /up-to-date Chrome, Edge, Firefox or Safari/ : /right-click/,
      );
    },
  );

  test.each<[string, Partial<Report>, Problem | undefined, boolean]>([
    ["a complete scan", {}, undefined, true],
    ["a crash after the last stage", {}, "failed", false],
    ["a locked file", { gaps: ["encrypted"] }, undefined, false],
    ["an archive", { file: fileOf("zip", "a.zip") }, undefined, false],
    [
      "text collecting that was skipped",
      { stages: { type: "done", structure: "done", rules: "done", strings: "skipped" } },
      undefined,
      true,
    ],
  ])("%s is finished or not", (_name, changes, problem, finished) => {
    const result = decide({ report: buildReport(changes) }, unknown, graded, problem);
    expect(result.finished).toBe(finished);
  });
});

describe("the steps after opening malware", () => {
  const steps = (family?: FamilySlug) =>
    decide({ report: withRule(buildReport(), family ? { family } : {}) }, unknown, graded).steps;

  test.each(["lumma", "remcos", "amadey", "lockbit", undefined] as const)(
    "%s: the guide opens on the phone before the internet goes off",
    (family) => {
      const opened = steps(family).filter(({ when }) => when === "opened");
      const guide = opened.findIndex((step) => step.guide !== undefined);
      const offline = opened.findIndex(({ text }) => text.includes("off the internet"));
      expect(opened[guide]).toMatchObject({ onPhone: true });
      expect(guide).toBeLessThan(offline);
      expect(opened.filter((step) => step.guide !== undefined)).toHaveLength(1);
    },
  );

  test("the message goes along with the file", () => {
    expect(steps()[0]?.text).toContain("the message it came in");
  });
});

describe("families", () => {
  const malicious = (...names: (string | undefined)[]) =>
    names.reduce<Report>(
      (report, family, index) =>
        withRule(report, { name: `Rule_${index}`, ...(family !== undefined && { family }) }),
      buildReport(),
    );

  test.each(familySlugs)("%s leads to its page and the guide for its kind", (slug) => {
    const result = decide({ report: malicious(slug) }, unknown, graded, undefined, everyPage);
    expect(result).toMatchObject({
      level: "malicious",
      family: slug,
      familyPage: true,
      guide: guideFor(families[slug].kind),
    });
    expect(result.summary).toContain(families[slug].name);
  });

  test("without a page the family and its guide still show", () => {
    expect(decide({ report: malicious("vidar") }, unknown, graded)).toMatchObject({
      family: "vidar",
      familyPage: false,
      guide: "password-stealer",
    });
  });

  test.each<[string, (string | undefined)[], Result["guide"]]>([
    ["two of one kind", ["lumma", "vidar"], "password-stealer"],
    ["two kinds", ["lumma", "lockbit"], "something-installed"],
  ])("%s: no family is chosen", (_name, names, guide) => {
    const result = decide({ report: malicious(...names) }, unknown, graded, undefined, everyPage);
    expect(result.family).toBeUndefined();
    expect(result.familyPage).toBe(false);
    expect(result.guide).toBe(guide);
    expect(result.reasons[0]?.claim).toContain("rules for more than one family");
  });

  test.each([["constructor"], ["medusa"], [undefined]])("%s is not a family we name", (family) => {
    const result = decide({ report: malicious(family) }, unknown, graded, undefined, everyPage);
    expect(result.family).toBeUndefined();
    expect(result.guide).toBe("something-installed");
    expect(result.reasons[0]?.claim).toBe("One rule written for known malware matched this file.");
  });

  test("the file and YARAify can point at different families", () => {
    const result = decide(
      { report: malicious("lumma") },
      answer(seen({ rules: ["Graded_Remcos"] })),
      graded,
    );
    expect(result.family).toBeUndefined();
    expect(result.summary).toContain("more than one family");
  });

  test("a suspicious rule never names a family", () => {
    const report = withRule(buildReport(), { grade: "suspicious", family: "lumma" });
    const result = decide({ report }, unknown, graded, undefined, everyPage);
    expect(result.family).toBeUndefined();
    expect(
      JSON.stringify([result.summary, result.reasons.map(({ claim }) => claim)]),
    ).not.toContain("Lumma");
  });

  test("a disputed rule names no family and opens no page", () => {
    const result = decide(
      { report: malicious("lumma") },
      answer(notListed, published),
      graded,
      undefined,
      everyPage,
    );
    expect(result).toMatchObject({
      level: "suspicious",
      familyPage: false,
      guide: "something-installed",
    });
    expect(result.family).toBeUndefined();
    expect(result.summary).toMatch(/our sources disagree about this file/i);
    expect(notesOf(result)[0]).toMatch(/may simply be wrong/);
  });
});

describe("lookup answers", () => {
  test.each([
    "Graded_Odd",
    "Somebody_Elses",
    "graded_lumma",
    "constructor",
    "__proto__",
    "toString",
  ])("YARAify's rule %s doesn't count", (name) => {
    const result = decide({ report: buildReport() }, answer(seen({ rules: [name] })), graded);
    expect(result.level).toBe("no-known-threats");
    expect(result.notes).toContainEqual({
      text: "A rule on a malware research list matched it, but we don't count that rule as proof.",
      proof: [expect.objectContaining({ source: "YARAify", fact: `Rule ${name}` })],
    });
  });

  test.each<[string, Result["level"], FamilySlug | undefined]>([
    ["Graded_Lumma", "malicious", "lumma"],
    ["Agreed", "malicious", "lumma"],
    ["Two_Families", "malicious", undefined],
    ["Two_Grades", "no-known-threats", undefined],
    ["example/Graded_Lumma", "no-known-threats", undefined],
  ])("YARAify's bare rule name %s is matched to our grades", (name, level, family) => {
    const lookup = answer(seen({ rules: [name] }));
    const result = decide({ report: buildReport() }, lookup, graded);
    expect(result.level).toBe(level);
    expect(result.family).toBe(family);
  });

  test("a third-party signature alone is a note", () => {
    const name = "SecuriteInfo.com.HTML-18414.UNOFFICIAL";
    const result = decide({ report: buildReport() }, answer(seen({ clamav: [name] })), graded);
    expect(result.level).toBe("no-known-threats");
    expect(result.notes).toContainEqual({
      text: "One extra antivirus list reacted to it. Such lists raise more false alarms, so one alone doesn't count.",
      proof: [
        expect.objectContaining({ source: "YARAify", fact: `Third-party ClamAV name: ${name}` }),
      ],
    });
  });

  test("a note never denies the agreement that a reason reports", () => {
    const agreeing = ["SecuriteInfo.com.X.UNOFFICIAL", "winnow.malware.x.UNOFFICIAL"];
    const alone = ["Somebody.Malware.1.UNOFFICIAL", "Somebody.Malware.2.UNOFFICIAL"];
    const lookup = answer(seen({ clamav: [...agreeing, ...alone] }));
    const result = decide({ report: buildReport() }, lookup, graded);
    expect(signalsOf(result)).toEqual(["antivirus-detection"]);
    expect(notesOf(result).join(" ")).not.toMatch(/agree/);
    expect(notesOf(result)).toContain(
      "Two more detections came from extra antivirus lists. Such lists raise more false alarms, so we don't count them.",
    );
  });

  test("two third parties count and are named as such", () => {
    const clamav = ["SecuriteInfo.com.HTML-1.UNOFFICIAL", "Porcupine.Malware.2.UNOFFICIAL"];
    const result = decide({ report: buildReport() }, answer(seen({ clamav })), graded);
    expect(result.level).toBe("suspicious");
    expect(result.reasons[0]?.claim).toBe(
      "SecuriteInfo and Porcupine each have a third-party ClamAV signature that matches this exact file.",
    );
    expect(result.reasons[0]?.proof).toHaveLength(2);
    expect(result.summary).toMatch(/warning sign/);
  });

  test("a CIRCL entry that says nothing about the file softens nothing", () => {
    const empty: Circl = { status: "listed", fileName: null, source: null, trust: null };
    const result = decide({ report: withRule(buildReport()) }, answer(notListed, empty), graded);
    expect(result.level).toBe("malicious");
    expect(signalsOf(result)).toEqual(["rule-malicious"]);
  });

  test("CIRCL's doubt keeps a listed file from softening a rule", () => {
    const doubted: Circl = { ...published, trust: 20 };
    const result = decide({ report: withRule(buildReport()) }, answer(notListed, doubted), graded);
    expect(result.level).toBe("malicious");
    expect(signalsOf(result)).toEqual(["rule-malicious"]);
    expect(textOf(result)).toContain("low trust score");
  });

  test.each<[LookupOutcome, string]>([
    ["skipped", "We didn't check the known-malware lists. Offline check is on."],
    [
      "busy",
      "We didn't check the known-malware lists. The lookup is busy, so try again in a minute.",
    ],
    ["unavailable", "We didn't check the known-malware lists. The lookup didn't answer."],
    [
      answer({ status: "disabled" }),
      "We didn't check the known-malware lists. That lookup is switched off.",
    ],
    [
      answer({ status: "unavailable" }),
      "We didn't check the known-malware lists. They didn't answer.",
    ],
    [
      answer(notListed, { status: "unavailable" }),
      "CIRCL's public list of known software didn't answer.",
    ],
    [unknown, "No malware list we asked has seen this file."],
    [unknown, "It isn't on CIRCL's public list of known software. Most files aren't."],
  ])("%j is explained", (lookup, note) => {
    expect(notesOf(decide({ report: buildReport() }, lookup, graded))).toContain(note);
  });
});

describe("the EICAR test file", () => {
  const parts = [
    "X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
    "EICAR-STANDARD",
    "-ANTIVIRUS-TEST-FILE!",
    "$H+H*",
  ];
  const contents = parts.join("");
  const digest = (algorithm: string, text: string) =>
    createHash(algorithm).update(text).digest("hex");
  const covering = (length: number) => [{ pattern: "$a", offset: 0, length, hex: "58", text: "X" }];
  const harmless = {
    level: "malicious",
    title: "This is a harmless test file",
    harmlessTest: true,
  };

  test.each(
    ["", "\n", "\r\n"].flatMap((end) =>
      ["md5", "sha1", "sha256"].map((kind) => [kind, end] as const),
    ),
  )("%s fingerprint with ending %j", (algorithm, end) => {
    const result = decide({ hash: digest(algorithm, contents + end) }, "skipped", graded);
    expect(result).toMatchObject(harmless);
    expect(signalsOf(result)).toEqual(["test-file"]);
    expect(result.guide).toBeUndefined();
    expect(result.family).toBeUndefined();
  });

  test("stays harmless when lists, antivirus and rules all react", () => {
    const report = withRule(
      buildReport({
        file: fileOf("text", "eicar.com", 68),
        gaps: ["unsupported"],
        hashes: { md5: "", sha1: "", sha256: digest("sha256", contents) },
      }),
      { name: "Eicar_Test", matches: covering(68) },
    );
    const lookup = answer(seen({ clamav: ["Win.Test.EICAR_HDB-1"] }), published);
    const result = decide({ report }, lookup, graded);
    expect(result).toMatchObject(harmless);
    expect(result.reasons).toHaveLength(1);
    expect(result.reasons[0]?.proof.length).toBeGreaterThanOrEqual(3);
  });

  test.each<[string, number, number, boolean]>([
    ["the whole string and nothing else", 69, 68, true],
    ["the string at the start of something longer", 4_096, 68, false],
    ["only part of the string", 70, 34, false],
  ])("a rule covering %s", (_name, size, length, expected) => {
    const report = withRule(buildReport({ file: fileOf("text", "a.txt", size) }), {
      name: "SUSP_Just_EICAR",
      grade: "suspicious",
      matches: covering(length),
    });
    expect(decide({ report }, unknown, graded).harmlessTest).toBe(expected);
  });

  test("the name alone proves nothing", () => {
    const report = buildReport({ file: fileOf("exe", "eicar.exe", 68) });
    const lookup = answer(seen({ clamav: ["Win.Test.EICAR_HDB-1"] }));
    expect(decide({ report }, lookup, graded)).toMatchObject({
      harmlessTest: false,
      level: "suspicious",
    });
  });
});

describe("proof", () => {
  test("a rule reason carries the match and the author's credit", () => {
    const [reason] = decide({ report: scenarios.stealer() }, unknown, graded).reasons;
    expect(reason?.claim).toBe("Two rules written for Lumma matched this file.");
    expect(reason?.proof).toMatchObject([
      { from: "file", rule: { author: "A. Researcher", licence: "MIT", total: 2 } },
      { from: "file", rule: { author: "B. Analyst", licence: "BSD-2-Clause" } },
    ]);
  });

  test("a rule that hit the file and a part shows both, once each", () => {
    let report = withRule(buildReport(), { family: "lumma" });
    report = withRule(report, { family: "lumma", part: "word/vbaProject.bin" });
    const [reason] = decide({ report }, unknown, graded).reasons;
    expect(reason?.claim).toBe("One rule written for Lumma matched this file.");
    expect(reason?.proof.map((item) => item.from === "file" && item.rule?.part)).toEqual([
      undefined,
      "word/vbaProject.bin",
    ]);
  });

  test("every rule that matched is counted, however few of them the proof lists", () => {
    const report = Array.from({ length: 30 }).reduce<Report>(
      (made, _, index) => withRule(made, { name: `Rule_${index}`, family: "lumma" }),
      buildReport(),
    );
    const [signal] = report.signals;
    if (!signal) throw new Error("the report holds no signal");
    const capped = { ...report, signals: [{ ...signal, evidence: signal.evidence.slice(0, 24) }] };
    const [reason] = decide({ report: capped }, unknown, graded).reasons;
    expect(reason?.claim).toBe("30 rules written for Lumma matched this file.");
    expect(reason?.proof).toHaveLength(24);
  });

  test("a signal whose evidence is missing still counts and still has proof", () => {
    const report = buildReport({ signals: [{ id: "rule-malicious", evidence: ["gone"] }] });
    const result = decide({ report }, unknown, graded);
    expect(result.level).toBe("malicious");
    expect(result.reasons[0]?.proof).toHaveLength(1);
  });

  test("lookup proof names its source and links to it", () => {
    const lookup = answer(seen({ rules: ["Graded_Lumma"] }), published);
    const result = decide({ hash }, lookup, graded);
    expect(result.reasons.map(({ proof }) => proof[0])).toEqual([
      {
        from: "lookup",
        source: "YARAify",
        link: `https://yaraify.abuse.ch/sample/${hash}/`,
        fact: "Rule Graded_Lumma",
      },
      {
        from: "lookup",
        source: "CIRCL hashlookup",
        link: `https://hashlookup.circl.lu/lookup/sha256/${hash}`,
        fact: "Listed as tool.exe, from NSRL, trust 50 of 100",
      },
    ]);
  });
});
