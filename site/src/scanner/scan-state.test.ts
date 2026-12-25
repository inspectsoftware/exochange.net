import { describe, expect, test } from "vitest";
import { buildReport, scenarios } from "../../../tests/reports.ts";
import { newScan, stoppedBy, withNews } from "./scan-state.ts";

const hashes = { sha1: "b".repeat(40), sha256: "c".repeat(64) };
const waiting = { type: "done", structure: "done", rules: "waiting", strings: "waiting" } as const;
const partial = buildReport({ stages: waiting });
const reported = (json: string) => withNews(newScan(true), { kind: "report", json, final: false });

describe("withNews", () => {
  test("keeps earlier news when more arrives", () => {
    const first = withNews(newScan(true), { kind: "hashes", hashes, complete: false });
    const second = withNews(first, {
      kind: "report",
      json: JSON.stringify(partial),
      final: false,
    });
    expect(second).toEqual({
      fractionRead: 1,
      hashesComplete: false,
      engine: "loading",
      hashes,
      report: partial,
    });
  });

  test.each(Object.entries(scenarios))("accepts the %s report", (_name, build) => {
    expect(reported(JSON.stringify(build())).report).toEqual(build());
  });

  test.each([
    ["broken JSON", "{"],
    ["another shape", "{}"],
    ["a wrong value", JSON.stringify({ ...partial, schema: 2 })],
    [
      "a signal without evidence",
      JSON.stringify({ ...partial, signals: [{ id: "packed", evidence: [] }] }),
    ],
  ])("throws on %s", (_name, json) => {
    expect(() => reported(json)).toThrow();
  });
});

describe("stoppedBy", () => {
  test.each([
    ["timed-out", "timed-out"],
    ["failed", "failed"],
  ] as const)("a scan that %s keeps finished stages and closes the others", (problem, ending) => {
    const stopped = stoppedBy(reported(JSON.stringify(partial)), problem);
    expect(stopped.problem).toBe(problem);
    expect(stopped.report).toEqual({
      ...partial,
      stages: { type: "done", structure: "done", rules: ending, strings: ending },
    });
  });

  test("works before there is a report", () => {
    expect(stoppedBy(newScan(true), "failed")).toEqual({ ...newScan(true), problem: "failed" });
  });
});
