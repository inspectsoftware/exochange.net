import { parseArgs } from "node:util";
import { decide, type VerdictLevel } from "../site/src/verdict/index.ts";
import { readReport } from "./check-report.ts";
import { type Levels, measure } from "./clean-files.ts";
import { exoscan } from "./exoscan.ts";

type Alarm = { level: VerdictLevel; name: string; sha256: string; reasons: string[] };

async function judgeFolders(folders: string[], limit: string) {
  const levels: Levels = {};
  const alarms: Alarm[] = [];
  for await (const line of exoscan(["--limit", limit], folders)) {
    const report = readReport(line);
    const { level, reasons } = decide({ report }, "skipped", {});
    levels[level] = (levels[level] ?? 0) + 1;
    if (level === "malicious" || level === "suspicious") {
      const rules = report.rules.filter(({ grade }) => grade !== "ungraded");
      alarms.push({
        level,
        name: report.file.name,
        sha256: report.hashes.sha256,
        reasons: [...reasons.map(({ signal }) => signal), ...rules.map(({ key }) => key)],
      });
    }
  }
  return { levels, alarms };
}

const { values, positionals } = parseArgs({
  options: { limit: { type: "string", default: "20000" } },
  allowPositionals: true,
});
if (positionals.length === 0) throw new Error("Name at least one folder with clean files");

const { levels, alarms } = await judgeFolders(positionals, values.limit);
for (const { level, name, sha256, reasons } of alarms) {
  console.log(`${level}: ${name} ${sha256}\n  ${reasons.join(", ")}`);
}
const { scanned, judged, suspicious, problems } = measure(levels);
console.log(`${scanned} files scanned, ${judged} got an answer`, levels);
console.log(`${(suspicious * 100).toFixed(2)}% of those are suspicious`);
if (problems.length > 0) {
  console.error(problems.join("\n"));
  process.exitCode = 1;
}
