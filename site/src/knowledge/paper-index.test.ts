import { expect, test } from "vitest";
import { byFamily, byTopic, byYear, namedAuthors, topicSlug } from "./paper-index.ts";
import type { Paper } from "./schema.ts";

const paper = (id: string, details: Partial<Paper>): Paper => ({
  id,
  title: `Paper ${id}`,
  authors: ["A. Author"],
  publisher: "Publisher",
  year: 2020,
  url: `https://example.org/${id}`,
  topics: ["Packers"],
  families: [],
  summary: "What the paper shows, in one sentence.",
  ...details,
});
const titles = (papers: Paper[]) => papers.map(({ title }) => title);

const library = [
  paper("b", { year: 2024, topics: ["Packers", "Process injection"], families: ["lumma"] }),
  paper("a", { year: 2024, topics: ["process injection"], families: ["lumma", "emotet"] }),
  paper("c", { year: 1984, topics: ["Theory"] }),
];

test("years run from new to old, titles from A to Z", () => {
  expect(byYear(library).map(({ year, papers }) => [year, titles(papers)])).toEqual([
    [2024, ["Paper a", "Paper b"]],
    [1984, ["Paper c"]],
  ]);
});

test("a topic written in two ways gets one page", () => {
  expect(byTopic(library).map(({ slug, papers }) => [slug, titles(papers)])).toEqual([
    ["packers", ["Paper b"]],
    ["process-injection", ["Paper b", "Paper a"]],
    ["theory", ["Paper c"]],
  ]);
});

test("a topic starts with a capital letter", () => {
  expect(byTopic([paper("d", { topics: ["reverse engineering"] })])).toMatchObject([
    { slug: "reverse-engineering", name: "Reverse engineering" },
  ]);
});

test("families carry their display name", () => {
  expect(byFamily(library).map(({ name, papers }) => [name, papers.length])).toEqual([
    ["Emotet", 1],
    ["Lumma", 2],
  ]);
});

test.each([
  ["C2 & networks", "c2-networks"],
  ["Anti-analysis (sandbox)", "anti-analysis-sandbox"],
])("%s lives at %s", (topic, slug) => {
  expect(topicSlug(topic)).toBe(slug);
});

test.each([
  [["Ada Lovelace"], ["Ada Lovelace"], 0],
  [["A", "B", "C", "D", "E"], ["A", "B", "C", "D", "E"], 0],
  [["A", "B", "C", "D", "E", "F"], ["A", "B", "C", "D"], 2],
])("authors %j", (authors, names, others) => {
  expect(namedAuthors(authors)).toEqual({ names, others });
});
