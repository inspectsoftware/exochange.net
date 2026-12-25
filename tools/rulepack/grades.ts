import { z } from "zod";
import { type FamilySlug, familySlugs } from "../../shared/families.ts";

const reason = z.string().trim().min(1);
const ruleKey = z.string().regex(/^[a-z][a-z0-9-]*\/\w+$/);
const family = z.enum(familySlugs);

const gradeSchema = z.discriminatedUnion("grade", [
  z.strictObject({ grade: z.literal("malicious"), family }),
  z.strictObject({ grade: z.literal("suspicious"), family: family.exactOptional() }),
]);

export type Grade = z.infer<typeof gradeSchema>;
export type Grades = Record<string, Grade>;
export type FamiliesWithoutRules = Partial<Record<FamilySlug, string>>;

export const parseGrades = (json: string): Grades =>
  z.record(ruleKey, gradeSchema).parse(JSON.parse(json));

export const parseFamiliesWithoutRules = (json: string): FamiliesWithoutRules =>
  z.partialRecord(family, reason).parse(JSON.parse(json));

export const parseExclusions = (json: string): Record<string, string> =>
  z.record(ruleKey, reason).parse(JSON.parse(json));

export function gradeProblems(
  grades: Grades,
  familiesWithoutRules: FamiliesWithoutRules,
  packed: ReadonlySet<string>,
): string[] {
  const covered = new Set(Object.values(grades).map((grade) => grade.family));
  return [
    ...Object.keys(grades)
      .filter((key) => !packed.has(key))
      .map((key) => `${key} is graded but isn't in the pack`),
    ...familySlugs.flatMap((slug) => {
      const isExplained = familiesWithoutRules[slug] !== undefined;
      if (covered.has(slug) === isExplained) {
        return isExplained
          ? [`${slug} has graded rules and an entry in rules/families.json`]
          : [`${slug} has no graded rule and no entry in rules/families.json`];
      }
      return [];
    }),
  ];
}
