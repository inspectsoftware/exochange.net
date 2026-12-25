import type { FamilyPage } from "./schema.ts";

export type Source = FamilyPage["sources"][number];
export type Citation = { number: number; anchor: string; source: Source };
export type Cite = (sourceIds: readonly string[]) => Citation[];

export const numberSources = (sources: readonly Source[]): Citation[] =>
  sources.map((source, index) => ({ number: index + 1, anchor: `source-${source.id}`, source }));

export function citeFrom(sources: readonly Source[]): Cite {
  const numbered = numberSources(sources);
  return (ids) => numbered.filter(({ source }) => ids.includes(source.id));
}
