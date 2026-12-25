import { expect, test } from "vitest";
import { DEPTH_LIMIT_BYTES, depthLimit } from "./depth-limit.ts";

test.each([
  ["a computer", { memoryGigabytes: 8, coarsePointer: false }, "computer"],
  ["a computer that hides its memory", { coarsePointer: false }, "computer"],
  ["a computer with little memory", { memoryGigabytes: 2, coarsePointer: false }, "phone"],
  ["a phone with much memory", { memoryGigabytes: 8, coarsePointer: true }, "phone"],
  ["a phone that hides its memory", { coarsePointer: true }, "phone"],
] as const)("%s gets the right limit", (_name, device, kind) => {
  expect(depthLimit(device)).toBe(DEPTH_LIMIT_BYTES[kind]);
});
