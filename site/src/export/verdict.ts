import type { CountRequest } from "../../../shared/contract.ts";
import type { FamilySlug } from "../../../shared/families.ts";
import type { Report } from "../../../shared/report.ts";
import type { LookupOutcome, Problem } from "../verdict/index.ts";

export type ExportedVerdict = {
  level: CountRequest["verdict"];
  finished: boolean;
  harmlessTest: boolean;
  summary: string;
  family?: FamilySlug;
  reasons: readonly { signal: string; claim: string }[];
  notes: readonly { text: string }[];
};

export type ExportedScan = {
  report: Report;
  verdict: ExportedVerdict;
  lookup: LookupOutcome;
  problem?: Problem;
  scannedAt: Date;
};
