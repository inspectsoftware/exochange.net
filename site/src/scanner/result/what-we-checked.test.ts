import { expect, test } from "vitest";
import { buildReport, fileOf, scenarios, withRule } from "../../../../tests/reports.ts";
import { ruleCheck } from "./what-we-checked.ts";

const ungraded = { grade: "ungraded" } as const;

test.each([
  ["no report", undefined, undefined],
  ["rules that didn't finish", scenarios.stoppedScan(), undefined],
  ["a graded match", scenarios.stealer(), undefined],
  ["no match", buildReport(), "We compared it with our malware rules, and none matched."],
  ["no match in a locked file", scenarios.lockedDocument(), "No malware rule matched the part"],
  [
    "no match in an archive",
    scenarios.archive(),
    "We compared only its outside with our malware rules, and none matched.",
  ],
  [
    "no match in an RTF document",
    buildReport({ file: fileOf("rtf", "a.rtf"), gaps: ["unsupported"] }),
    "We compared only its outside with our malware rules, and none matched.",
  ],
  [
    "one ungraded match",
    withRule(buildReport(), ungraded),
    "A rule we haven't tested yet matched. We don't count it.",
  ],
  [
    "two ungraded rules",
    withRule(withRule(buildReport(), { ...ungraded, name: "A" }), { ...ungraded, name: "B" }),
    "2 rules we haven't tested yet matched. We don't count them.",
  ],
  [
    "one ungraded rule that matched the file and a part of it",
    withRule(withRule(buildReport(), ungraded), { ...ungraded, part: "macro" }),
    "A rule we haven't tested yet matched. We don't count it.",
  ],
])("%s", (_name, report, text) => {
  if (text === undefined) expect(ruleCheck(report)).toBeUndefined();
  else expect(ruleCheck(report)).toContain(text);
});
