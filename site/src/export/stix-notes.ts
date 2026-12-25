import type { Indicator, Report } from "../../../shared/report.ts";
import {
  gapNames,
  groupBy,
  stageNames,
  stateNames,
  uncapitalized,
  unfinishedStages,
} from "../verdict/index.ts";

export const HARMLESS_TEST_NOTICE =
  "This is a harmless file made for testing antivirus programs. Scanners flag it on purpose.";

export function describePartialScan({ stages, gaps }: Pick<Report, "stages" | "gaps">): string {
  const unfinished = unfinishedStages(stages).map(
    ({ stage, state }) => `${stageNames[stage]} (${uncapitalized(stateNames[state])})`,
  );
  return [
    "This scan is partial, so harmful content may have been missed.",
    ...(unfinished.length > 0 ? [`Not finished: ${unfinished.join(", ")}.`] : []),
    ...(gaps.length > 0 ? [`Limits: ${gaps.map((gap) => gapNames[gap]).join(", ")}.`] : []),
    "The JSON report lists the details.",
  ].join(" ");
}

export function describeOmitted(omitted: Indicator[]): string {
  const kinds = groupBy(omitted, ({ kind }) => kind);
  const counts = [...kinds].map(([kind, { length }]) => `${kind}: ${length}`).join(", ");
  return `Some values found in the file could not be written as STIX objects and are left out (${counts}). The JSON report lists them.`;
}
