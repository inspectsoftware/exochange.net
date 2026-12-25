import { readdirSync, readFileSync } from "node:fs";
import { basename, join } from "node:path";
import { describe, expect, test } from "vitest";
import { families } from "../../../shared/families.ts";
import { familyPage, guidePage, paper } from "./schema.ts";

const content = join(import.meta.dirname, "../content");
const pagesIn = (folder: string) =>
  readdirSync(join(content, folder))
    .filter((file) => file.endsWith(".json"))
    .map((file) => ({
      file,
      page: JSON.parse(readFileSync(join(content, folder, file), "utf8")) as unknown,
    }));

const schemas = { families: familyPage, guides: guidePage, papers: paper };

for (const [folder, schema] of Object.entries(schemas)) {
  describe(folder, () => {
    for (const { file, page } of pagesIn(folder)) {
      test(file, () => {
        const parsed = schema.parse(page);
        expect("slug" in parsed ? parsed.slug : parsed.id).toBe(basename(file, ".json"));
      });
    }
  });
}

test("every launch family has a page", () => {
  const written = pagesIn("families").map(({ file }) => basename(file, ".json"));
  expect(written.sort()).toEqual(Object.keys(families).sort());
});

const [sample] = pagesIn("families");
const withClaim = (text: string) => ({
  ...familyPage.parse(sample?.page),
  whatItIs: [{ text, sources: familyPage.parse(sample?.page).whatItIs[0]?.sources }],
});

test("code in a claim needs a mark on both sides", () => {
  expect(familyPage.safeParse(withClaim("It starts `sample.exe` at once.")).success).toBe(true);
  expect(familyPage.safeParse(withClaim("It starts `sample.exe at once.")).success).toBe(false);
});

test("family pages point at papers that exist", () => {
  const papers = new Set(pagesIn("papers").map(({ file }) => basename(file, ".json")));
  const missing = pagesIn("families").flatMap(({ file, page }) =>
    familyPage
      .parse(page)
      .papers.filter((id) => !papers.has(id))
      .map((id) => `${file}: ${id}`),
  );
  expect(missing).toEqual([]);
});
