import type { Report } from "../../../../shared/report.ts";

const canReadOnlyTheOutside = ({ kind, format }: Report["file"]) =>
  kind === "archive" || format === "rtf" || format === "msi";

export function ruleCheck(report: Report | undefined): string | undefined {
  if (report?.stages.rules !== "done") return undefined;
  if (report.rules.some(({ grade }) => grade !== "ungraded")) return undefined;
  const count = new Set(report.rules.map(({ key }) => key)).size;
  if (count === 1) return "A rule we haven't tested yet matched. We don't count it.";
  if (count > 1) return `${count} rules we haven't tested yet matched. We don't count them.`;
  if (canReadOnlyTheOutside(report.file)) {
    return "We compared only its outside with our malware rules, and none matched.";
  }
  return report.gaps.length > 0
    ? "No malware rule matched the part of it that we could read."
    : "We compared it with our malware rules, and none matched.";
}
