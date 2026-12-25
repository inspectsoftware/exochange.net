import { type FamilySlug, families } from "../../../shared/families.ts";
import type { Paper } from "./schema.ts";

export type PaperShelf<Slug extends string = string> = {
  slug: Slug;
  name: string;
  papers: Paper[];
};
export type FamilyShelf = PaperShelf<FamilySlug>;
export type PaperYear = { year: number; papers: Paper[] };

export const topicSlug = (topic: string): string =>
  topic
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "");

export const topicName = (topic: string): string =>
  topic.slice(0, 1).toUpperCase() + topic.slice(1);

function collect<Slug extends string>(
  papers: readonly Paper[],
  shelvesOf: (paper: Paper) => { slug: Slug; name: string }[],
): PaperShelf<Slug>[] {
  const shelves = new Map<Slug, PaperShelf<Slug>>();
  for (const paper of papers) {
    for (const { slug, name } of shelvesOf(paper)) {
      const shelf = shelves.get(slug) ?? { slug, name, papers: [] };
      if (!shelf.papers.includes(paper)) shelf.papers.push(paper);
      shelves.set(slug, shelf);
    }
  }
  return [...shelves.values()].sort((a, b) => a.name.localeCompare(b.name, "en"));
}

export const byTopic = (papers: readonly Paper[]): PaperShelf[] =>
  collect(papers, ({ topics }) =>
    topics.map((topic) => ({ slug: topicSlug(topic), name: topicName(topic) })),
  );

export const byFamily = (papers: readonly Paper[]): FamilyShelf[] =>
  collect(papers, (paper) => paper.families.map((slug) => ({ slug, name: families[slug].name })));

export function byYear(papers: readonly Paper[]): PaperYear[] {
  const years = new Map<number, Paper[]>();
  for (const paper of papers) years.set(paper.year, [...(years.get(paper.year) ?? []), paper]);
  return [...years]
    .sort(([a], [b]) => b - a)
    .map(([year, found]) => ({
      year,
      papers: found.sort((a, b) => a.title.localeCompare(b.title, "en")),
    }));
}

const NAMED_AUTHORS = 4;

export function namedAuthors(authors: readonly string[]): { names: string[]; others: number } {
  const shown = authors.length <= NAMED_AUTHORS + 1 ? authors.length : NAMED_AUTHORS;
  return { names: authors.slice(0, shown), others: authors.length - shown };
}
