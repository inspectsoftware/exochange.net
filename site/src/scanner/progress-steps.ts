import type { Report } from "../../../shared/report.ts";
import { stageNames } from "../verdict/stages.ts";
import type { EngineState, Scan } from "./scan-state.ts";

export type LookupProgress = "waiting" | "asking" | "answered" | "switched-off";
type StepState = "waiting" | "working" | "done" | "skipped";
export type ProgressStep = { label: string; state: StepState; detail: string };

type StageState = Report["stages"]["rules"];

const stateWords: Record<StepState, string> = {
  waiting: "Waiting",
  working: "Working",
  done: "Done",
  skipped: "Skipped",
};

const step = (label: string, state: StepState, detail = stateWords[state]): ProgressStep => ({
  label,
  state,
  detail,
});

const percent = new Intl.NumberFormat("en-US", { style: "percent" });

function readingStep({ hashes, fractionRead }: Scan): ProgressStep {
  const label = "Reading the file";
  if (hashes) return step(label, "done");
  return step(label, "working", fractionRead > 0 ? percent.format(fractionRead) : undefined);
}

const loadingSteps: Record<EngineState, ProgressStep> = {
  loading: step("Loading the scanner", "working", "Only once per visit"),
  ready: step("Loading the scanner", "done"),
  missing: step("Loading the scanner", "skipped", "It didn't load"),
  "not-needed": step("Loading the scanner", "skipped", "Not needed"),
};

const stagesInside = ["structure", "rules", "strings"] as const;

const settledStates: Record<Exclude<StageState, "waiting">, StepState> = {
  done: "done",
  skipped: "skipped",
  failed: "skipped",
  "timed-out": "skipped",
};

function insideSteps({ engine, hashesComplete, report }: Scan): ProgressStep[] {
  if (engine === "not-needed") {
    return stagesInside.map((stage) =>
      step(stageNames[stage], "skipped", "Too big to look inside"),
    );
  }
  if (engine === "missing") {
    return stagesInside.map((stage) => step(stageNames[stage], "skipped"));
  }
  let previousSettled = engine === "ready" && hashesComplete;
  return stagesInside.map((stage) => {
    const state = report?.stages[stage] ?? "waiting";
    const label = stageNames[stage];
    if (state !== "waiting") return step(label, settledStates[state]);
    const current = previousSettled ? "working" : "waiting";
    previousSettled = false;
    return step(label, current);
  });
}

const lookupSteps: Record<LookupProgress, ProgressStep> = {
  waiting: step("Asking the known-malware lists", "waiting"),
  asking: step("Asking the known-malware lists", "working"),
  answered: step("Asking the known-malware lists", "done"),
  "switched-off": step("Asking the known-malware lists", "skipped", "Offline check is on"),
};

export const progressSteps = (scan: Scan, lookup: LookupProgress): ProgressStep[] => [
  readingStep(scan),
  loadingSteps[scan.engine],
  ...insideSteps(scan),
  lookupSteps[lookup],
];

export const currentStep = (steps: readonly ProgressStep[]): string =>
  steps.find(({ state }) => state === "working")?.label ?? "";
