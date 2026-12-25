import { unfinishedStages } from "../verdict/index.ts";
import { toFileText } from "./file-text.ts";
import { LIVE_VALUES_NOTICE } from "./live-values.ts";
import { techniquesOf } from "./techniques.ts";
import type { ExportedScan } from "./verdict.ts";

export function toJson({ report, verdict, lookup, problem, scannedAt }: ExportedScan): string {
  const { level, finished, harmlessTest, family, summary, reasons, notes } = verdict;
  return toFileText({
    notice: LIVE_VALUES_NOTICE,
    format: "exochange-report",
    formatVersion: 1,
    tool: { name: "exochange", version: report.engine.version, rulePack: report.engine.rulepack },
    scannedAt: scannedAt.toISOString(),
    verdict: {
      level,
      harmlessTest,
      family,
      summary,
      reasons: reasons.map(({ signal, claim }) => ({ signal, claim })),
      notes: notes.map(({ text }) => text),
    },
    coverage: {
      finished,
      problem,
      unfinishedStages: unfinishedStages(report.stages),
      gaps: report.gaps,
    },
    lists: typeof lookup === "string" ? { status: lookup } : { status: "answered", ...lookup },
    techniques: techniquesOf(report),
    report,
  });
}
