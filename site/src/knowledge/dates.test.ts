import { describe, expect, test } from "vitest";
import { isReviewOld, readableDate } from "./dates.ts";

test.each([
  ["2024", "2024"],
  ["2025-05", "May 2025"],
  ["2025-01-01", "January 1, 2025"],
])("%s reads as %s", (date, expected) => {
  expect(readableDate(date)).toBe(expected);
});

test("something that isn't a date is refused", () => {
  expect(() => readableDate("last week")).toThrow("last week");
});

describe("a review", () => {
  const today = new Date("2026-12-22T09:00:00Z");
  test.each([
    ["never happened", null, false],
    ["is from today", "2026-12-22", false],
    ["is 179 days old", "2026-06-26", false],
    ["is 181 days old", "2026-06-24", true],
  ])("that %s", (_name, reviewed, old) => {
    expect(isReviewOld(reviewed, today)).toBe(old);
  });
});
