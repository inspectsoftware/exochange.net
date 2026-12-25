import type { Report } from "../../../shared/report.ts";

const extensions = { json: "json", stix: "stix.json" };

export const downloadName = (
  report: Pick<Report, "hashes">,
  format: keyof typeof extensions,
): string => `exochange-${report.hashes.sha256.slice(0, 16)}.${extensions[format]}`;
