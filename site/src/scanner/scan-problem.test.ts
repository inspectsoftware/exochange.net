import { expect, test } from "vitest";
import { SIZE_LIMIT_BYTES, sizeProblem } from "./scan-problem.ts";

test.each([
  [0, "empty"],
  [1, undefined],
  [SIZE_LIMIT_BYTES, undefined],
  [SIZE_LIMIT_BYTES + 1, "too-large"],
])("a file of %i bytes gives %s", (bytes, problem) => {
  expect(sizeProblem(bytes)).toBe(problem);
});
