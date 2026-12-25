import { createReadStream } from "node:fs";
import { createInterface } from "node:readline";
import { isDeepStrictEqual } from "node:util";
import { type Report, report } from "../shared/report.ts";

export type Problem = { file: string; reason: string };

export function readReport(line: string): Report {
  const given: unknown = JSON.parse(line);
  const parsed = report.parse(given);
  if (!isDeepStrictEqual(parsed, given)) {
    throw new Error("the report has fields that shared/report.ts doesn't know");
  }
  return parsed;
}

async function check(input: NodeJS.ReadableStream): Promise<number> {
  const formats = new Map<string, number>();
  const problems: Problem[] = [];
  for await (const line of createInterface({ input, crlfDelay: Number.POSITIVE_INFINITY })) {
    if (line === "") continue;
    try {
      const { file } = readReport(line);
      formats.set(file.format, (formats.get(file.format) ?? 0) + 1);
    } catch (error) {
      problems.push({
        file: /"name":"[^"]*"/.exec(line)?.[0] ?? line.slice(0, 80),
        reason: error instanceof Error ? error.message : String(error),
      });
    }
  }
  const total = [...formats.values()].reduce((sum, count) => sum + count, 0);
  console.log(`${total} reports fit shared/report.ts, ${problems.length} don't`);
  console.log(Object.fromEntries([...formats].toSorted()));
  for (const { file, reason } of problems) console.error(`${file}: ${reason}`);
  return total > 0 && problems.length === 0 ? 0 : 1;
}

if (import.meta.main) {
  const [path] = process.argv.slice(2);
  process.exitCode = await check(path ? createReadStream(path) : process.stdin);
}
