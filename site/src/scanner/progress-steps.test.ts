import { expect, test } from "vitest";
import { buildReport } from "../../../tests/reports.ts";
import { currentStep, type LookupProgress, progressSteps } from "./progress-steps.ts";
import { newScan, type Scan } from "./scan-state.ts";

const hashes = { sha1: "b".repeat(40), sha256: "c".repeat(64) };
const read = { hashes, fractionRead: 1, hashesComplete: true };
const after = (stages: Partial<ReturnType<typeof buildReport>["stages"]>): Partial<Scan> => ({
  ...read,
  engine: "ready",
  report: buildReport({
    stages: {
      type: "done",
      structure: "waiting",
      rules: "waiting",
      strings: "waiting",
      ...stages,
    },
  }),
});

const cases: [string, Partial<Scan>, LookupProgress, string, string][] = [
  ["just started", {}, "waiting", "Reading the file", "wwpppp"],
  ["hashes known, engine still loading", read, "asking", "Loading the scanner", "dwpppw"],
  ["engine ready", { ...read, engine: "ready" }, "asking", "Looking inside", "ddwppw"],
  ["type known", after({}), "answered", "Looking inside", "ddwppd"],
  [
    "structure done",
    after({ structure: "done" }),
    "answered",
    "Comparing with malware rules",
    "dddwpd",
  ],
  [
    "rules done",
    after({ structure: "skipped", rules: "done" }),
    "switched-off",
    "Collecting text and addresses",
    "ddsdws",
  ],
  [
    "all but the lists done",
    after({ structure: "done", rules: "done", strings: "done" }),
    "asking",
    "Asking the known-malware lists",
    "dddddw",
  ],
  ["engine missing", { ...read, engine: "missing" }, "answered", "", "dssssd"],
  [
    "too big",
    { engine: "not-needed", fractionRead: 0.42 },
    "waiting",
    "Reading the file",
    "wssssp",
  ],
];

const letters = { waiting: "p", working: "w", done: "d", skipped: "s" };

test.each(cases)("%s", (_name, changes, lookup, current, states) => {
  const steps = progressSteps({ ...newScan(true), ...changes }, lookup);
  expect(steps.map(({ state }) => letters[state]).join("")).toBe(states);
  expect(currentStep(steps)).toBe(current);
});

test("shows how much of a large file is read", () => {
  const [reading] = progressSteps({ ...newScan(false), fractionRead: 0.42 }, "waiting");
  expect(reading?.detail).toBe("42%");
});
