import type { MarkdownInstance } from "astro";
import { asSection } from "./results-section.ts";

const documents = import.meta.glob<MarkdownInstance<Record<string, unknown>>>(
  "../../../docs/results.md",
  { eager: true },
);
const written = await Object.values(documents)[0]?.compiledContent();

export const measuredResults = written && asSection(written);
