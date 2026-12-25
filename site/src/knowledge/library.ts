import { getCollection } from "astro:content";
import {
  type FamilyKind,
  type FamilySlug,
  familyKinds,
  guideSlugs,
  families as knownFamilies,
} from "../../../shared/families.ts";
import { isReviewOld, REVIEW_LASTS_DAYS } from "./dates.ts";
import type { FamilyPage, GuidePage } from "./schema.ts";

export type Family = FamilyPage & { name: string; kind: FamilyKind; software: readonly string[] };

const contentOf = <Data>(entries: { data: Data }[]): Data[] => entries.map(({ data }) => data);

function describe(page: FamilyPage): Family {
  const { name, kind, attack } = knownFamilies[page.slug];
  return { ...page, name, kind, software: attack };
}

function warnAboutOldReviews(pages: (FamilyPage | GuidePage)[]) {
  for (const { slug, reviewed } of pages) {
    if (isReviewOld(reviewed, new Date())) {
      console.warn(`${slug}: the review of ${reviewed} is over ${REVIEW_LASTS_DAYS} days old`);
    }
  }
}

export const families: Family[] = contentOf(await getCollection("families"))
  .map(describe)
  .sort((a, b) => a.name.localeCompare(b.name, "en"));

export const guides: GuidePage[] = contentOf(await getCollection("guides")).sort(
  (a, b) => guideSlugs.indexOf(a.slug) - guideSlugs.indexOf(b.slug),
);

export const papers = contentOf(await getCollection("papers"));

warnAboutOldReviews([...families, ...guides]);

const familyPages = new Set<FamilySlug>(families.map(({ slug }) => slug));
export const hasPage = (slug: FamilySlug): boolean => familyPages.has(slug);

export const familiesByKind = familyKinds
  .map((kind) => ({ kind, families: families.filter((family) => family.kind === kind) }))
  .filter((group) => group.families.length > 0);
