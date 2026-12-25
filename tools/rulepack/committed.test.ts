import { readFileSync } from "node:fs";
import { expect, test } from "vitest";
import {
  gradeProblems,
  parseExclusions,
  parseFamiliesWithoutRules,
  parseGrades,
} from "./grades.ts";
import { parseSources } from "./sources.ts";

const read = (name: string) =>
  readFileSync(new URL(`../../rules/${name}`, import.meta.url), "utf8");

const grades = parseGrades(read("grades.json"));
const graded = Object.keys(grades);

test("every launch family has graded rules or a reason why not", () => {
  const familiesWithoutRules = parseFamiliesWithoutRules(read("families.json"));
  expect(gradeProblems(grades, familiesWithoutRules, new Set(graded))).toEqual([]);
});

test("grades and exclusions name known sources and don't contradict each other", () => {
  const sources = Object.keys(parseSources(read("sources.json")));
  const excluded = Object.keys(parseExclusions(read("excluded.json")));
  const namespaces = new Set([...graded, ...excluded].map((key) => key.split("/")[0]));
  expect(sources).toEqual(expect.arrayContaining([...namespaces]));
  expect(excluded.filter((key) => grades[key])).toEqual([]);
});
