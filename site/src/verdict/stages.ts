import type { Report } from "../../../shared/report.ts";

type Stages = Report["stages"];
type StageState = Stages[keyof Stages];

export type UnfinishedStage = { stage: keyof Stages; state: Exclude<StageState, "done"> };

export const stageNames: Record<keyof Stages, string> = {
  type: "Finding the file type",
  structure: "Looking inside",
  rules: "Comparing with malware rules",
  strings: "Collecting text and addresses",
};

export const stateNames: Record<StageState, string> = {
  done: "Done",
  skipped: "Skipped",
  failed: "Failed",
  "timed-out": "Stopped, out of time",
  waiting: "Not started",
};

export const gapNames: Record<Report["gaps"][number], string> = {
  unsupported: "Holds or is a type we can't look inside",
  encrypted: "Locked with a password",
  damaged: "Damaged or incomplete",
  "unpacking-stopped": "Unpacks into more than we can check",
};

const stageOrder = Object.keys(stageNames) as (keyof Stages)[];

export const unfinishedStages = (stages: Stages): UnfinishedStage[] =>
  stageOrder.flatMap((stage) => {
    const state = stages[stage];
    const leftOutOnPurpose = stage === "strings" && state === "skipped";
    return state === "done" || leftOutOnPurpose ? [] : [{ stage, state }];
  });
