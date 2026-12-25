import { describe, expect, test } from "vitest";
import { report as reportSchema } from "../../../shared/report.ts";
import { buildReport } from "../../../tests/reports.ts";
import { exportOf, scenarios } from "../../../tests/sample-exports.ts";
import { decide, type LookupOutcome, type Problem } from "../verdict/index.ts";
import { toJson } from "./json.ts";

const textOf = (scenario: Parameters<typeof exportOf>[0]) => toJson(exportOf(scenario));
const exported = (report = buildReport(), lookup: LookupOutcome = "skipped", problem?: Problem) =>
  JSON.parse(
    textOf({
      report,
      verdict: decide({ report }, lookup, {}, problem),
      lookup,
      ...(problem && { problem }),
    }),
  );

describe("toJson", () => {
  test.each(Object.entries(scenarios))("%s keeps the whole report unchanged", (_name, scenario) => {
    const file = JSON.parse(textOf(scenario));
    expect(file.report).toEqual(scenario.report);
    expect(reportSchema.safeParse(file.report).success).toBe(true);
  });

  test("says who made it, when, and that the values are live", () => {
    expect(JSON.parse(textOf(scenarios["malicious, one family"]))).toMatchObject({
      notice: expect.stringMatching(/real and live.*Do not click/),
      tool: { name: "exochange", version: "0.1.0", rulePack: "2026-12-22-0123abcd" },
      scannedAt: "2026-12-22T10:11:12.345Z",
      verdict: {
        level: "malicious",
        harmlessTest: false,
        family: "lumma",
        summary: "What the page says about the file.",
        reasons: [{ signal: "rule-malicious", claim: "Two rules written for Lumma matched." }],
        notes: [],
      },
      coverage: { finished: true, unfinishedStages: [], gaps: [] },
      techniques: [
        { id: "T1055", name: "Process Injection" },
        { id: "T1685", name: "Disable or Modify Tools" },
      ],
    });
  });

  test("marks the stages that did not finish", () => {
    expect(JSON.parse(textOf(scenarios["partial scan"])).coverage).toEqual({
      finished: false,
      unfinishedStages: [
        { stage: "structure", state: "failed" },
        { stage: "rules", state: "timed-out" },
        { stage: "strings", state: "waiting" },
      ],
      gaps: ["encrypted"],
    });
  });

  test("a crash after the last stage doesn't count as finished", () => {
    expect(exported(buildReport(), "skipped", "failed").coverage).toMatchObject({
      finished: false,
      problem: "failed",
    });
  });

  test("text that was skipped on purpose doesn't make a scan partial", () => {
    const stages = { type: "done", structure: "done", rules: "done", strings: "skipped" } as const;
    expect(exported(buildReport({ stages })).coverage).toEqual({
      finished: true,
      unfinishedStages: [],
      gaps: [],
    });
  });

  test.each<LookupOutcome>(["skipped", "busy", "unavailable"])(
    "says that the lists were %s",
    (lookup) => {
      const file = exported(buildReport(), lookup);
      expect(file.lists).toEqual({ status: lookup });
      expect(file.verdict.notes.join(" ")).toContain("We didn't check the known-malware lists.");
      expect(file.verdict.summary).toContain("That doesn't prove it is safe.");
    },
  );

  test("keeps what each list answered", () => {
    const lookup: LookupOutcome = {
      yaraify: { status: "listed", clamav: [], rules: ["Somebody_Elses"] },
      circl: { status: "unavailable" },
      bazaar: { status: "disabled" },
    };
    expect(exported(buildReport(), lookup).lists).toEqual({ status: "answered", ...lookup });
  });

  test("writes hidden characters as visible escapes", () => {
    const text = textOf(scenarios["hostile text"]);
    expect(text).not.toMatch(/[\p{Cf}\p{Zl}\p{Zp}]/u);
    expect(text).toContain(String.raw`\u202e\u200b\udb40\udc41`);
  });
});
