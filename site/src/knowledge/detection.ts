import * as z from "zod/mini";
import { type FamilySlug, familySlugs } from "../../../shared/families.ts";
import { type RuleSource, ruleSources } from "./credits.ts";

const family = z.enum(familySlugs);
const gradesFile = z.record(
  z.string().check(z.regex(/^[a-z][a-z0-9-]*\/\w+$/)),
  z.object({ grade: z.enum(["malicious", "suspicious"]), family: z.optional(family) }),
);
const familiesFile = z.partialRecord(family, z.string());
const catalogFile = z.object({
  rules: z.record(
    z.string(),
    z.object({ url: z.optional(z.string().check(z.regex(/^https:\/\/\S+$/))) }),
  ),
});

export type GradedRule = {
  name: string;
  grade: "malicious" | "suspicious";
  source: string;
  url?: string;
};
export type Detection = { rules: GradedRule[]; missingBecause?: string };

type RuleFiles = {
  grades?: unknown;
  families?: unknown;
  catalog?: unknown;
  sources: readonly RuleSource[];
};

export function readDetection(files: RuleFiles): (slug: FamilySlug) => Detection {
  const grades = Object.entries(gradesFile.parse(files.grades ?? {}));
  const reasons = familiesFile.parse(files.families ?? {});
  const catalog = catalogFile.parse(files.catalog ?? { rules: {} });

  return (slug) => {
    const rules = grades.flatMap(([key, { grade, family }]): GradedRule[] => {
      if (family !== slug) return [];
      const [sourceId = "", name = ""] = key.split("/");
      const source = files.sources.find(({ id }) => id === sourceId);
      const url = catalog.rules[key]?.url ?? source?.url;
      return [{ name, grade, source: source?.name ?? sourceId, ...(url && { url }) }];
    });
    const missingBecause = reasons[slug];
    return { rules, ...(missingBecause && { missingBecause }) };
  };
}

const ruleFiles = import.meta.glob("../../../rules/{grades,families}.json", {
  eager: true,
  import: "default",
});

const catalogs = import.meta.glob("../engine/generated/catalog.json", {
  eager: true,
  import: "default",
});

export const detectionOf = readDetection({
  grades: ruleFiles["../../../rules/grades.json"],
  families: ruleFiles["../../../rules/families.json"],
  catalog: Object.values(catalogs)[0],
  sources: ruleSources,
});
