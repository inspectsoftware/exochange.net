import { describe, expect, expectTypeOf, test } from "vitest";
import type { LookupResponse } from "../../../shared/contract.ts";
import { familySlugs } from "../../../shared/families.ts";
import { behaviourIds, type EngineSignal, type Report } from "../../../shared/report.ts";
import {
  buildReport,
  fact,
  fileOf,
  scenarios,
  withBehaviour,
  withRule,
  withSignal,
} from "../../../tests/reports.ts";
import { explanations } from "./explanations.ts";
import {
  type BehaviourText,
  behavioursIn,
  behaviourTexts,
  decide,
  type GradedRules,
  type LookupOutcome,
  type Problem,
  type Reason,
  type Result,
  type SignalId,
} from "./index.ts";
import { type Cause, fingerprintGaps, gaps, problems } from "./unfinished.ts";

const graded: GradedRules = { "example/Graded_Lumma": { grade: "malicious", family: "lumma" } };
const hash = "ab".repeat(32);
const testFileHash = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
const listed = (clamav: string[], rules: string[] = []): LookupResponse["yaraify"] => ({
  status: "listed",
  clamav,
  rules,
});
const answer = (
  yaraify: LookupResponse["yaraify"],
  circl: LookupResponse["circl"] = { status: "not-listed" },
): LookupOutcome => ({ yaraify, circl, bazaar: { status: "disabled" } });
const published = { status: "listed", fileName: "tool.exe", source: "NSRL", trust: 50 } as const;
const HOSTILE = `<b>\u202E${"x".repeat(500)}\u0000`;

const lookups: LookupOutcome[] = [
  "skipped",
  "busy",
  "unavailable",
  answer({ status: "disabled" }),
  answer({ status: "unavailable" }, { status: "unavailable" }),
  answer({ status: "not-listed" }),
  answer({ status: "not-listed" }, published),
  answer({ status: "not-listed" }, { ...published, trust: 10 }),
  answer(listed([])),
  answer(listed(["Win.Trojan.Test-1"], ["Graded_Lumma", "Other"])),
  answer(listed(["Win.Trojan.Test-1", "Win.Trojan.Test-2", "PUA.Win.Tool-1"], ["Other", "Third"])),
  answer(listed(["SecuriteInfo.com.A.UNOFFICIAL"])),
  answer(listed(["SecuriteInfo.com.A.UNOFFICIAL", "SecuriteInfo.com.B.UNOFFICIAL"])),
  answer(listed(["SecuriteInfo.com.A.UNOFFICIAL", "winnow.malware.B.UNOFFICIAL"])),
  answer(listed(["Win.Trojan.Test-1", "SecuriteInfo.com.A.UNOFFICIAL"])),
  answer({ status: "not-listed" }, { ...published, fileName: null, source: null, trust: null }),
  answer(listed([HOSTILE, `PUA.${HOSTILE}`], [HOSTILE]), {
    ...published,
    fileName: HOSTILE,
    source: HOSTILE,
  }),
];

const sign = fact("Sign", "shown by the engine");
const weakSigns = withSignal(
  withSignal(withSignal(buildReport(), "unsigned", sign), "packed", sign),
  "code-injection",
  sign,
);
const reports: Report[] = [
  ...Object.values(scenarios).map((scenario) => scenario()),
  weakSigns,
  withSignal(withSignal(weakSigns, "stored-secrets", sign), "analysis-evasion", sign),
  withSignal(buildReport(), "signature-mismatch", sign),
  withSignal(buildReport(), "disguised-name", sign),
  withRule(buildReport(), { grade: "suspicious" }),
  withRule(withRule(buildReport(), { grade: "suspicious", name: "A" }), {
    grade: "suspicious",
    name: "B",
    part: "macro",
  }),
  ...familySlugs.map((family) => withRule(buildReport(), { family })),
  withRule(withRule(buildReport(), { name: "A", family: "lumma" }), {
    name: "B",
    family: "lockbit",
  }),
];

const problemIds = Object.keys(problems) as Problem[];
const results: Result[] = [
  ...reports.flatMap((report) => lookups.map((lookup) => decide({ report }, lookup, graded))),
  ...lookups.flatMap((lookup) => [
    decide({ hash }, lookup, graded),
    decide({ hash: testFileHash }, lookup, graded),
    ...problemIds.flatMap((problem) => [
      decide({ hash }, lookup, graded, problem),
      decide({}, lookup, graded, problem),
    ]),
  ]),
];

const causes = [problems, gaps, fingerprintGaps].flatMap((texts) => Object.values<Cause>(texts));
const reasons = new Map(
  results.flatMap((result) => result.reasons.map((reason) => [reason.claim, reason] as const)),
);
const claims = [...reasons.keys()];
const details = [...reasons.values()].flatMap(({ detail }) => detail ?? []);
const summaries = [
  ...results.map(({ summary }) => summary),
  ...causes.map((cause) => cause.summary),
];
const notes = results.flatMap((result) => result.notes.map(({ text }) => text));
const steps = [
  ...results.flatMap((result) => result.steps.map(({ text }) => text)),
  ...causes.flatMap((cause) => [...cause.steps, cause.caution ?? []].flat()),
];
const behaviours = Object.values(behaviourTexts).flatMap(({ title, meaning }) => [title, meaning]);
const everyText = [
  ...new Set([
    ...claims,
    ...details,
    ...summaries,
    ...notes,
    ...steps,
    ...behaviours,
    ...results.map(({ title }) => title),
  ]),
];

const sentencesOf = (text: string) => text.split(/(?<=[.?!])\s+(?=[A-Z<])/);

describe("every text", () => {
  test("the collection covers every signal and every level", () => {
    const signals = new Set(
      results.flatMap((result) => result.reasons.map(({ signal }) => signal)),
    );
    const unreachable: SignalId[] = ["listed-malware"];
    expect([...signals, ...unreachable].toSorted()).toEqual(Object.keys(explanations).toSorted());
    expect(new Set(results.map(({ level }) => level)).size).toBe(4);
  });

  test.each<[string, RegExp]>([
    ["safe or clean as a result", /\b(?:safe|safely|clean|trusted|trustworthy|guaranteed?)\b/i],
    ["a dash or an exclamation mark", /[–—!]/],
    ["hype", /\b(?:instantly|powerful|advanced|100%|military|state-of-the-art|best)\b/i],
    ["British spelling", /\b(?:analys(?:e|ed|ing)|colour|recognis|licen[c]e|centre|organis)/i],
    [
      "an unexplained technical word",
      /\b(?:payload|obfuscat\w*|heuristic|entropy|hash|sha-?256|binary|executable|malicious code|C2|trojan horse|dropper|persistence|sandbox|exploit|API|registry|PE)\b/,
    ],
    ["hidden characters", /[\p{Cc}\p{Cf}]/u],
  ])("never holds %s", (_name, banned) => {
    const texts = everyText
      .map((text) => text.replaceAll(/doesn't prove it is safe\./gi, ""))
      .filter((text) => banned.test(text));
    expect(texts).toEqual([]);
  });

  test("sentences stay short", () => {
    const long = everyText
      .flatMap(sentencesOf)
      .filter((sentence) => sentence.split(/\s+/).length > 26);
    expect(long).toEqual([]);
  });

  test.each<[string, string[], number]>([
    ["claims", claims, 165],
    ["details", details, 230],
    ["summaries", summaries, 165],
    ["notes", notes, 230],
    ["steps", steps, 170],
    ["behaviours", behaviours, 170],
  ])("%s stay short", (_name, texts, limit) => {
    expect(texts.filter((text) => text.length > limit)).toEqual([]);
  });

  test("a claim is one sentence", () => {
    expect(
      claims.filter((claim) => sentencesOf(claim).length !== 1 || !claim.endsWith(".")),
    ).toEqual([]);
  });

  test("a reason reports a match and never says what the file is", () => {
    const accusation = /\b(?:is|was) (?:a |an )?(?:virus|malware|Lumma|LockBit)\b|This is/;
    expect(claims.filter((claim) => accusation.test(claim))).toEqual([]);
  });
});

describe("every result", () => {
  test("says each thing once", () => {
    for (const result of results) {
      const texts = [
        ...result.reasons.map(({ claim }) => claim),
        ...result.notes.map(({ text }) => text),
        ...result.steps.map(({ text }) => text),
      ];
      expect(new Set(texts).size).toBe(texts.length);
    }
  });

  test("covers a file that isn't opened yet and one that is, unless nothing was found", () => {
    for (const { level, steps: advice } of results) {
      const times = new Set(advice.map(({ when }) => when));
      expect(times.has("not-opened")).toBe(true);
      expect(times.has("opened")).toBe(level !== "no-known-threats");
    }
  });

  test("no known threats always says what that doesn't mean", () => {
    const quiet = results.filter(({ level }) => level === "no-known-threats");
    expect(quiet.length).toBeGreaterThan(0);
    for (const { summary } of quiet) expect(summary).toContain("That doesn't prove it is safe.");
  });

  test("a missing answer always has its reason", () => {
    for (const { level, summary } of results) {
      if (level === "not-analyzed") expect(causes.map((cause) => cause.summary)).toContain(summary);
    }
  });

  test("lists that weren't asked are mentioned", () => {
    for (const lookup of lookups.slice(0, 5)) {
      for (const report of reports) {
        const texts = decide({ report }, lookup, graded).notes.map(({ text }) => text);
        expect(texts.join(" ")).toContain("We didn't check the known-malware lists.");
      }
    }
  });

  test("the guide has one step for an opened file, the last one unless the internet goes off", () => {
    for (const { guide, level, steps: advice } of results) {
      expect(advice.flatMap((step) => step.guide ?? [])).toEqual(guide ? [guide] : []);
      const step = advice.find((candidate) => candidate.guide);
      if (step) expect(step.when).toBe("opened");
      if (step && level !== "malicious") expect(advice.at(-1)).toBe(step);
    }
  });

  test("advice differs by verdict and by what the malware does", () => {
    const adviceFor = (report: Report) =>
      decide({ report }, "skipped", graded)
        .steps.map(({ text }) => text)
        .join(" ");
    const byKind = [
      withRule(buildReport(), { family: "lumma" }),
      withRule(buildReport(), { family: "remcos" }),
      withRule(buildReport(), { family: "amadey" }),
      withRule(buildReport(), { family: "lockbit" }),
      withRule(buildReport()),
      scenarios.activePdf(),
      scenarios.lockedDocument(),
      scenarios.signedProgram(),
    ].map(adviceFor);
    expect(new Set(byKind).size).toBe(byKind.length);
  });
});

describe("claims use what was found", () => {
  const claimIn = (report: Report, signal: SignalId) =>
    decide({ report }, "skipped", graded).reasons.find((reason) => reason.signal === signal)?.claim;
  const office = scenarios.macroDocument().office;
  const pdf = scenarios.activePdf().pdf;
  const officeWith = (signal: EngineSignal) => (changes: Partial<NonNullable<Report["office"]>>) =>
    withSignal(
      buildReport({
        file: fileOf("ooxml", "a.docx"),
        ...(office && { office: { ...office, macros: [], ...changes } }),
      }),
      signal,
      sign,
    );
  const withLinks = officeWith("remote-content");
  const withOffice = officeWith("embedded-program");
  const link = (kind: "template" | "object", target: string) =>
    withLinks({ links: [{ kind, origin: "document", target }] });
  const withPdf = (changes: Partial<NonNullable<Report["pdf"]>>) =>
    withSignal(
      buildReport({
        file: fileOf("pdf", "a.pdf"),
        ...(pdf && { pdf: { ...pdf, actions: [], scripts: [], embedded: [], ...changes } }),
      }),
      "pdf-active",
      sign,
    );

  test.each<[SignalId, Report, string]>([
    [
      "rule-malicious",
      withRule(buildReport(), { family: "lumma", part: "macro" }),
      "One rule written for Lumma matched something inside this file.",
    ],
    [
      "macro-autorun",
      scenarios.macroDocument(),
      "A macro called AutoOpen runs by itself and can start programs or save files.",
    ],
    [
      "remote-content",
      scenarios.remoteTemplate(),
      "It loads a template from files[.]example[.]test when you open it.",
    ],
    [
      "remote-content",
      link("object", "\\\\files.example.test\\share\\a.xlsx"),
      "It loads content from files[.]example[.]test when you open it.",
    ],
    [
      "remote-content",
      link("template", "javascript:alert(1)"),
      "It loads a template from another place when you open it.",
    ],
    [
      "remote-content",
      link("template", `https://bank.example.${"a.".repeat(60)}real-owner.test/x`),
      `It loads a template from …${"[.]a".repeat(12)}[.]real-owner[.]test when you open it.`,
    ],
    [
      "remote-content",
      withLinks({ dde: [{ origin: "document", command: "example" }] }),
      "It asks Office to run a command when you open it.",
    ],
    [
      "embedded-program",
      withOffice({ embedded: [{ name: "invoice.exe", size: 1, format: "exe" }] }),
      "It carries a program called invoice.exe inside it.",
    ],
    ["embedded-program", withOffice({ embedded: [] }), "It carries a program inside it."],
    ["pdf-active", scenarios.activePdf(), "It tries to start a program when you open it."],
    [
      "pdf-active",
      withPdf({ embedded: [{ name: "a.exe", size: 1, format: "exe" }] }),
      "It carries a program inside it.",
    ],
    [
      "pdf-active",
      withPdf({ scripts: [{ object: "1 0", source: "", truncated: false }] }),
      "It runs a script, a small program, when you open it.",
    ],
    [
      "script-dropper",
      scenarios.layeredScript(),
      "It hides code under two layers, then unpacks and runs it.",
    ],
    [
      "script-dropper",
      withBehaviour(withSignal(buildReport(), "script-dropper", sign), "downloads-files", sign),
      "It downloads something and runs it.",
    ],
    [
      "packed",
      scenarios.packedProgram(),
      "It is compressed with UPX, which hides its code until it runs.",
    ],
    [
      "disguised-name",
      withSignal(
        buildReport({ file: fileOf("exe", "invoice\u202Efdp.exe") }),
        "disguised-name",
        sign,
      ),
      "A hidden character in its name makes it look like a different kind of file.",
    ],
    [
      "disguised-name",
      withSignal(
        buildReport({ file: fileOf("javascript", "invoice.pdf.js") }),
        "disguised-name",
        sign,
      ),
      "It is a script, a small program, but its name makes it look like something else.",
    ],
  ])("%s: %#", (signal, report, claim) => {
    expect(claimIn(report, signal)).toBe(claim);
  });

  test.each<[string, string]>([
    ["https://good.example@evil.test/a.dotm", "evil[.]test"],
    ["\\\\evil.test@SSL\\DavWWWRoot\\a.dotm", "evil[.]test"],
    ["\\\\203.0.113.9\\share\\a.dotm", "203[.]0[.]113[.]9"],
    ["file://evil.test/a.dotm", "evil[.]test"],
    ["file:////evil.test/a.dotm", "evil[.]test"],
    ["mhtml:http://evil.test/a.mht!x", "evil[.]test"],
    ["http:\\\\evil.test\\a.dotm", "evil[.]test"],
    ["https://\u0440\u0430ypal.test/a.dotm", "xn--ypal-43d9g[.]test"],
    ["file:///C:/Templates/a.dotm", "another place"],
    ["C:\\Templates\\a.dotm", "another place"],
    ["\\\\?\\C:\\a.dotm", "another place"],
  ])("the address %s is shown as %s", (target, place) => {
    expect(claimIn(link("template", target), "remote-content")).toBe(
      `It loads a template from ${place} when you open it.`,
    );
  });

  test("a local template beside a command isn't blamed for it", () => {
    const report = withLinks({
      links: [{ kind: "template", origin: "document", target: "C:\\Templates\\a.dotm" }],
      dde: [{ origin: "document", command: "example" }],
    });
    expect(claimIn(report, "remote-content")).toBe(
      "It asks Office to run a command when you open it.",
    );
  });

  test("the antivirus name is quoted with who gave it", () => {
    const claimFor = (...clamav: string[]) =>
      decide({ hash }, answer(listed(clamav)), graded).reasons[0]?.claim;
    expect(claimFor("Win.Trojan.Test-1")).toBe(
      "The ClamAV antivirus detects it as Win.Trojan.Test-1.",
    );
    expect(claimFor("Win.Trojan.Test-1", "Win.Trojan.Test-2")).toBe(
      "The ClamAV antivirus detects it as Win.Trojan.Test-1 and one more name.",
    );
  });
});

describe("behaviours", () => {
  test("each has a text and shows its proof", () => {
    const report = behaviourIds.reduce(
      (made, id) => withBehaviour(made, id, fact("Import", id)),
      buildReport(),
    );
    const shown = behavioursIn(report);
    expect(shown.map(({ id }) => id)).toEqual(behaviourIds);
    for (const { id, proof } of shown) {
      expect(proof).toMatchObject([{ from: "file", evidence: { kind: "fact", value: id } }]);
    }
  });

  test("techniques are well-formed and none is a retired number", () => {
    for (const { technique } of Object.values(behaviourTexts)) {
      expect(technique.id).toMatch(/^T\d{4}(?:\.\d{3})?$/);
      expect(technique.id).not.toBe("T1562.001");
    }
  });
});

test("a missing text or proof doesn't compile", () => {
  type Texts = typeof explanations;
  expectTypeOf<Omit<Texts, "packed">>().not.toExtend<Texts>();
  expectTypeOf<Omit<typeof behaviourTexts, "uses-dde">>().not.toExtend<
    Record<string, BehaviourText> & typeof behaviourTexts
  >();
  expectTypeOf<Omit<Reason, "proof">>().not.toExtend<Reason>();
  expectTypeOf<[]>().not.toExtend<Reason["proof"]>();
});
