export type Problem =
  | "empty"
  | "too-large"
  | "unreadable"
  | "unsupported"
  | "still-loading"
  | "timed-out"
  | "failed"
  | "engine-not-loaded"
  | "too-big-to-look-inside";

export class ScanError extends Error {
  readonly problem: Problem;
  constructor(problem: Problem) {
    super(problem);
    this.problem = problem;
  }
}

export const SIZE_LIMIT_BYTES = 2 * 1024 ** 3;

export function sizeProblem(bytes: number): Problem | undefined {
  if (bytes === 0) return "empty";
  if (bytes > SIZE_LIMIT_BYTES) return "too-large";
  return undefined;
}
