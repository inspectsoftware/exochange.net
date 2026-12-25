import type { VerdictLevel } from "../site/src/verdict/index.ts";

export const FEWEST_JUDGED = 2_000;
export const MOST_SUSPICIOUS = 0.02;

export type Levels = Partial<Record<VerdictLevel, number>>;

export function measure(levels: Levels) {
  const scanned = Object.values(levels).reduce((sum, count) => sum + count, 0);
  const judged = scanned - (levels["not-analyzed"] ?? 0);
  const suspicious = (levels.suspicious ?? 0) / Math.max(judged, 1);
  const problems = [
    ...(levels.malicious ? [`${levels.malicious} clean files were called Malicious`] : []),
    ...(suspicious > MOST_SUSPICIOUS ? ["too many clean files were called Suspicious"] : []),
    ...(judged < FEWEST_JUDGED ? [`only ${judged} files got an answer, not ${FEWEST_JUDGED}`] : []),
  ];
  return { scanned, judged, suspicious, problems };
}
