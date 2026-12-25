import { type FamilySlug, families, familySlugs } from "../shared/families.ts";
import type { VerdictLevel } from "../site/src/verdict/index.ts";

export type Answer = { expected: FamilySlug; level: VerdictLevel; named?: FamilySlug };

const share = (part: number, whole: number) =>
  whole === 0 ? "0%" : `${((part * 100) / whole).toFixed(0)}%`;

function count(answers: Answer[]) {
  const at = (wanted: VerdictLevel) => answers.filter(({ level }) => level === wanted).length;
  return {
    files: answers.length,
    malicious: at("malicious"),
    suspicious: at("suspicious"),
    missed: at("no-known-threats"),
    unanswered: at("not-analyzed"),
    named: answers.filter(({ expected, named }) => expected === named).length,
  };
}

const cells = (label: string, answers: Answer[]) => {
  const { files, malicious, suspicious, missed, unanswered, named } = count(answers);
  const warned = share(malicious + suspicious, files);
  return [label, files, malicious, suspicious, missed, unanswered, named, warned];
};

export function detectionTable(answers: Answer[]): string {
  const rows = familySlugs.map((slug) =>
    cells(
      families[slug].name,
      answers.filter(({ expected }) => expected === slug),
    ),
  );
  return [
    [
      ...["Family", "Files", "Malicious", "Suspicious", "No known threats found"],
      ...["Couldn't analyze", "Right family named", "Warned"],
    ],
    Array(8).fill("---"),
    ...rows,
    cells("All", answers),
  ]
    .map((row) => `| ${row.join(" | ")} |`)
    .join("\n");
}
