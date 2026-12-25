import { expect, test } from "vitest";
import { detectionTable } from "./detection-rate.ts";

const rowOf = (table: string, label: string) =>
  table
    .split("\n")
    .find((line) => line.startsWith(`| ${label} |`))
    ?.split("|")
    .slice(2, -1)
    .map((cell) => cell.trim());

const table = detectionTable([
  { expected: "vidar", level: "malicious", named: "vidar" },
  { expected: "vidar", level: "malicious", named: "lumma" },
  { expected: "vidar", level: "suspicious" },
  { expected: "vidar", level: "no-known-threats" },
  { expected: "clop", level: "not-analyzed" },
]);

test("a family's row counts every answer and only its own name", () => {
  expect(rowOf(table, "Vidar")).toEqual(["4", "2", "1", "1", "0", "1", "75%"]);
});

test("a file we couldn't analyze isn't a warning", () => {
  expect(rowOf(table, "Clop")).toEqual(["1", "0", "0", "0", "1", "0", "0%"]);
});

test("the last row adds up all families", () => {
  expect(rowOf(table, "All")).toEqual(["5", "2", "1", "1", "1", "1", "60%"]);
});

test("a family without files is shown as empty", () => {
  expect(rowOf(table, "Akira")).toEqual(["0", "0", "0", "0", "0", "0", "0%"]);
});
