import { expect, test } from "vitest";
import { measure } from "./clean-files.ts";

test("enough clean files without alarms pass", () => {
  const measured = measure({ "no-known-threats": 1_980, suspicious: 20, "not-analyzed": 5_000 });
  expect(measured).toEqual({ scanned: 7_000, judged: 2_000, suspicious: 0.01, problems: [] });
});

test.each([
  ["a false Malicious", { "no-known-threats": 5_000, malicious: 1 }, /called Malicious/],
  [
    "more than 2% Suspicious among the files that got an answer",
    { "no-known-threats": 2_000, suspicious: 42, "not-analyzed": 9_000 },
    /called Suspicious/,
  ],
  ["too few answers", { "no-known-threats": 1_999, "not-analyzed": 9_000 }, /only 1999 files/],
  ["no files at all", {}, /only 0 files/],
])("%s fails", (_what, levels, problem) => {
  expect(measure(levels).problems.join()).toMatch(problem);
});
