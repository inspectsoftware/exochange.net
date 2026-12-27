import { readFileSync } from "node:fs";
import { expect, test } from "vitest";
import { harmlessFiles } from "./harmless-files.ts";

const report = readFileSync(new URL("../../../docs/results.md", import.meta.url), "utf8");

const filesIn = (row: string) => {
  const [, count = ""] = report.match(new RegExp(`^\\| ${row} +\\| ([\\d,]+)`, "m")) ?? [];
  return Number(count.replaceAll(",", ""));
};

test("the home page shows the numbers of the latest test report", () => {
  const { answered, malicious, suspicious } = harmlessFiles;
  expect(filesIn("Malicious")).toBe(malicious);
  expect(filesIn("Suspicious")).toBe(suspicious);
  expect(filesIn("Malicious") + filesIn("Suspicious") + filesIn("No known threats found")).toBe(
    answered,
  );
});
