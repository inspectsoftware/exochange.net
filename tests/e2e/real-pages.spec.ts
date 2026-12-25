import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { expect, test } from "@playwright/test";

const SITE = "site/dist";
const PHONE = { width: 320, height: 640 };

const files = new Set(
  readdirSync(SITE, { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile())
    .map((entry) => join(entry.parentPath, entry.name).replaceAll("\\", "/").slice(SITE.length)),
);
const pages = [...files]
  .filter((file) => file.endsWith(".html"))
  .map((file) => ({
    path: file.replace(/index\.html$/, "").replace(/\.html$/, ""),
    html: readFileSync(join(SITE, file), "utf8"),
  }));

test("every link on the real pages leads to a page and a place that exist", () => {
  const htmlOf = new Map(pages.map(({ path, html }) => [path, html]));
  const dead = pages.flatMap(({ path, html }) =>
    [...html.matchAll(/\shref="([/#][^"]*)"/g)]
      .map(([, address = ""]) => new URL(address, `https://site.test${path}`))
      .filter(({ pathname, hash }) => {
        const target = htmlOf.get(pathname);
        if (target === undefined) return !files.has(pathname);
        return hash !== "" && !target.includes(`id="${hash.slice(1)}"`);
      })
      .map(({ pathname, hash }) => `${path} -> ${pathname}${hash}`),
  );
  expect(pages.length).toBeGreaterThan(50);
  expect(dead).toEqual([]);
});

test("no real page scrolls sideways on a small phone", async ({ page }) => {
  test.setTimeout(90_000);
  await page.setViewportSize(PHONE);
  for (const { path } of pages) {
    await page.goto(path);
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    );
    expect(overflow, path).toBe(0);
  }
});
