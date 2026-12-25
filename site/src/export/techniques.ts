import type { Report } from "../../../shared/report.ts";
import { behaviourTexts, type Technique } from "../verdict/index.ts";

export const techniquesOf = (report: Pick<Report, "behaviours">): Technique[] => [
  ...new Set(report.behaviours.map(({ id }) => behaviourTexts[id].technique)),
];
