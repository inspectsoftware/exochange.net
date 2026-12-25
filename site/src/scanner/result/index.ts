import grades from "../../../../rules/grades.json";
import { hashKindOf } from "../../../../shared/contract.ts";
import { type FamilySlug, familySlugs } from "../../../../shared/families.ts";
import { decide, type GradedRules, type Problem, type Result } from "../../verdict/index.ts";
import type { LookupOutcome } from "../api.ts";
import type { Scan } from "../scan-state.ts";
import type { Checked } from "./sections.ts";
import { siteHas } from "./site-pages.ts";

export { default as ResultPage } from "./ResultPage.svelte";

export type Conclusion = {
  result: Result;
  checked: Checked;
  lookup: LookupOutcome;
  problem?: Problem;
  at: Date;
};

const graded = grades as GradedRules;

const familyPages = (): ReadonlySet<FamilySlug> =>
  new Set(familySlugs.filter((slug) => siteHas(`/families/${slug}/`)));

export function concludeFile(
  { name, size }: File,
  { report, hashes, problem }: Scan,
  lookup: LookupOutcome,
): Conclusion {
  const subject = report ? { report } : { ...(hashes && { hash: hashes.sha256 }) };
  return {
    result: decide(subject, lookup, graded, problem, familyPages()),
    checked: { file: { name, size }, hashes: hashes ?? {}, ...(report && { report }) },
    lookup,
    ...(problem && { problem }),
    at: new Date(),
  };
}

export function concludeHash(hash: string, lookup: LookupOutcome): Conclusion {
  const kind = hashKindOf(hash);
  return {
    result: decide({ hash }, lookup, graded, undefined, familyPages()),
    checked: { hashes: kind ? { [kind]: hash } : {} },
    lookup,
    at: new Date(),
  };
}
