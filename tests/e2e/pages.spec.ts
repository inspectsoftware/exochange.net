import { readdirSync, readFileSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { gzipSync } from "node:zlib";
import { expect, type Page, test } from "@playwright/test";
import { axe } from "./axe.ts";
import {
  type Build,
  buildSite,
  COMMAND,
  MARKUP,
  OLD_REVIEW,
  REGISTRY_KEY,
  siteContent,
} from "./sample-pages.ts";
import { type StaticSite, serveFolder } from "./static-site.ts";

const BUILD_LIMIT_MS = 150_000;
const PHONE = { width: 320, height: 640 };
const DESKTOP = { width: 1440, height: 900 };
const MOST_SCRIPT_BYTES = 60 * 1024;

const oneOfEachType = [
  "/",
  "/families/",
  "/families/lumma/",
  "/guides/",
  "/guides/password-stealer/",
  "/papers/",
  "/papers/topic/stealers/",
  "/papers/family/lumma/",
  "/how-it-works/",
  "/privacy/",
  "/disputes/",
  "/credits/",
  "/missing-page",
];

let built: Build;
let site: StaticSite;
let pages: Map<string, string>;

const pathOf = (file: string) => `/${file.replaceAll("\\", "/")}`.replace(/index\.html$/, "");

function readPages(folder: string): Map<string, string> {
  const files = readdirSync(folder, { recursive: true, encoding: "utf8" });
  return new Map(
    files
      .filter((file) => file.endsWith(".html"))
      .map((file) => [pathOf(file), readFileSync(join(folder, file), "utf8")]),
  );
}

const remove = ({ folder }: Build) => rmSync(dirname(folder), { recursive: true, force: true });

const attributes = (html: string, name: string) =>
  [...html.matchAll(new RegExp(`\\s${name}="([^"]*)"`, "g"))].map(([, value = ""]) => value);

const guideHeadings = [
  "Now",
  "Today",
  "Later",
  "Mistakes",
  "Get help",
  "Families this guide is for",
  "Sources",
];

const wordsOnTwoLines = (page: Page, selector: string) =>
  page.locator(selector).evaluateAll((elements) =>
    elements.flatMap((element) => {
      const text = element.firstChild;
      if (!(text instanceof Text)) return [];
      return [...text.data.matchAll(/\S+/g)].flatMap(({ 0: word, index }) => {
        const range = document.createRange();
        range.setStart(text, index);
        range.setEnd(text, index + word.length);
        const lines = new Set(Array.from(range.getClientRects(), ({ top }) => Math.round(top)));
        return lines.size > 1 ? [word] : [];
      });
    }),
  );

const overflowOf = (page: Page) =>
  page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);

test.describe.configure({ mode: "default" });

test.beforeAll(async () => {
  test.setTimeout(BUILD_LIMIT_MS);
  built = await buildSite(siteContent());
  expect(built.failed, built.output).toBe(false);
  pages = readPages(built.folder);
  site = await serveFolder(built.folder);
});

test.afterAll(() => {
  site?.close();
  if (built) remove(built);
});

test("a page without sources stops the build and is named", async () => {
  test.setTimeout(BUILD_LIMIT_MS);
  const content = siteContent();
  content.families.lumma = { ...content.families.lumma, sources: [] };
  const attempt = await buildSite(content);
  remove(attempt);
  expect(attempt.failed).toBe(true);
  expect(attempt.output).toMatch(/families.*lumma/);
  expect(attempt.output).toContain("sources");
});

test("the build warns about a review that is too old, and only about that one", () => {
  const warnings = built.output.split("\n").filter((line) => line.includes("the review of"));
  expect(warnings).toEqual([expect.stringContaining(`emotet: the review of ${OLD_REVIEW}`)]);
});

for (const width of [992, 1024, 1100, 1200]) {
  test(`the menu stays beside the name at ${width} px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 800 });
    for (const path of ["/", "/families/", "/guides/", "/how-it-works/"]) {
      await page.goto(site.origin + path);
      const lines = await page.locator(".top a").evaluateAll((links) =>
        links.map((link) => {
          const { top, bottom } = link.getBoundingClientRect();
          return Math.round((top + bottom) / 2 / 10);
        }),
      );
      expect(Math.max(...lines) - Math.min(...lines), path).toBeLessThanOrEqual(1);
    }
  });
}

test("every link inside the site leads to a page and a place that exist", () => {
  const files = new Set(
    readdirSync(built.folder, { recursive: true, encoding: "utf8" }).map(pathOf),
  );
  const dead = [...pages].flatMap(([from, html]) =>
    attributes(html, "href")
      .filter((href) => !href.startsWith("https://"))
      .filter((href) => {
        const { pathname, hash } = new URL(href, `http://site${from}`);
        const target = pages.get(pathname);
        if (target === undefined) return !files.has(pathname);
        return hash !== "" && !attributes(target, "id").includes(hash.slice(1));
      })
      .map((href) => `${from} -> ${href}`),
  );
  expect(pages.size).toBeGreaterThan(oneOfEachType.length);
  expect(dead).toEqual([]);
});

test("only the home page has a script, and no page has inline code or styles", () => {
  const withScript = [...pages].filter(([, html]) => html.includes("<script"));
  expect(withScript.map(([path]) => path)).toEqual(["/"]);
  for (const [path, html] of pages) {
    const tags = html.match(/<[a-z][^>]*>/g)?.join("\n") ?? "";
    expect(tags, path).not.toMatch(/<script(?![^>]*\ssrc=)|<style|\sstyle=|\son[a-z]+=/);
  }
});

test("home loads at most 60 KB of compressed scripts", async ({ page }) => {
  const loaded: string[] = [];
  page.on("request", (request) => {
    const { pathname } = new URL(request.url());
    if (pathname.endsWith(".js")) loaded.push(pathname);
  });
  await page.goto(`${site.origin}/`, { waitUntil: "networkidle" });
  expect(loaded).toContainEqual(expect.stringContaining("scan.worker"));
  const sizes = loaded.map((path) => gzipSync(readFileSync(join(built.folder, path))).length);
  expect(sizes.reduce((sum, size) => sum + size, 0)).toBeLessThan(MOST_SCRIPT_BYTES);
});

test("links to other sites don't tell them where the visitor came from", () => {
  for (const [path, html] of pages) {
    const outside = html.match(/<a\s[^>]*href="https:[^>]*>/g) ?? [];
    for (const link of outside) expect(link, path).toContain('rel="noreferrer"');
  }
});

test("the sitemap lists every page once", async ({ request }) => {
  const sitemap = await (await request.get(`${site.origin}/sitemap.xml`)).text();
  const listed = [...sitemap.matchAll(/<loc>([^<]+)<\/loc>/g)].map(
    ([, url = ""]) => new URL(url).pathname,
  );
  const expected = [...pages.keys()].filter((path) => path !== "/404.html");
  expect(listed.toSorted()).toEqual(expected.toSorted());
});

test.describe("without JavaScript", () => {
  test.use({ javaScriptEnabled: false });

  test("each type of page can be read, loads nothing from elsewhere and logs no error", async ({
    page,
  }) => {
    const outside: string[] = [];
    const complaints: string[] = [];
    page.on("request", (request) => {
      if (!request.url().startsWith(`${site.origin}/`)) outside.push(request.url());
    });
    page.on("console", (message) => {
      const isMissingPage = message.location().url.endsWith("/missing-page");
      if (message.type() === "error" && !isMissingPage) complaints.push(message.text());
    });
    for (const path of oneOfEachType) {
      await page.goto(site.origin + path);
      await expect(page.getByRole("heading", { level: 1 }), path).toHaveCount(1);
      await expect(page.getByRole("navigation", { name: "Main" }), path).toBeVisible();
      await expect(page.locator("meta[name=description]"), path).toHaveAttribute(
        "content",
        /\w{3}/,
      );
    }
    expect(outside).toEqual([]);
    expect(complaints).toEqual([]);
  });

  test("no page scrolls sideways on a small phone", async ({ page }) => {
    await page.setViewportSize(PHONE);
    for (const path of pages.keys()) {
      await page.goto(site.origin + path);
      expect(await overflowOf(page), path).toBe(0);
    }
  });

  test("home leads to the guide for someone whose passwords may be stolen", async ({ page }) => {
    await page.goto(`${site.origin}/`);
    await expect(page.locator("noscript p")).toBeVisible();
    await page.getByRole("link", { name: "My passwords or accounts may be stolen" }).click();
    await expect(page.getByRole("heading", { level: 1 })).toHaveText("My passwords may be stolen");
    await expect(page.getByRole("heading", { level: 2 })).toHaveText(guideHeadings);
  });

  test("home shows the names first, then what to do after opening a file", async ({ page }) => {
    await page.goto(`${site.origin}/`);
    const headings = page.locator("main > :not(#scanner) h2");
    await expect(headings.first()).toHaveText("What did it do to you?");
    const guidesPart = page.locator("section").filter({ hasText: "Already opened it?" });
    await expect(guidesPart.locator(".situations li")).toHaveText([
      "My passwords or accounts may be stolen",
      "My files are locked and I'm asked to pay",
    ]);
  });

  test("home marks the names that fit what happened, and leads to the guide", async ({ page }) => {
    await page.goto(`${site.origin}/`);
    const backgroundOf = (name: string) =>
      page
        .locator(".wall")
        .getByRole("link", { name, exact: true })
        .evaluate((link) => getComputedStyle(link).backgroundColor);
    const unmarked = await backgroundOf("Lumma");
    const nextStep = page.locator(".wall").getByRole("link", { name: "What to do now" });
    await expect(nextStep).toBeHidden();

    await page.getByText("Someone controls my computer").click();
    expect(await backgroundOf("Remcos")).not.toBe(unmarked);
    await expect(page.locator('[data-answer="remote-access"]')).toBeVisible();
    await expect(nextStep).toHaveCount(0);

    await page.getByText("It took my passwords").click();
    expect(await backgroundOf("Remcos")).toBe(unmarked);
    expect(await backgroundOf("Lumma")).not.toBe(unmarked);
    await nextStep.click();
    await expect(page.getByRole("heading", { level: 1 })).toHaveText("My passwords may be stolen");
  });

  test("a guide and a family name the address to open on a phone", async ({ page }) => {
    for (const path of ["/guides/password-stealer/", "/families/lumma/"]) {
      await page.goto(site.origin + path);
      await expect(page.getByText("exochange.net/guides/password-stealer/")).toBeVisible();
    }
  });

  test("a guide jumps to its parts, and first to where help is", async ({ page }) => {
    await page.goto(`${site.origin}/guides/password-stealer/`);
    const jumps = page.getByRole("navigation", { name: "On this page" }).getByRole("link");
    await expect(jumps).toHaveText([
      "Get help",
      ...guideHeadings.filter((heading) => heading !== "Get help"),
    ]);
    await jumps.first().click();
    await expect(page.locator(":target")).toHaveText("Get help");
  });

  test("a family jumps to what researchers need", async ({ page }) => {
    const jumps = page.getByRole("navigation", { name: "On this page" }).getByRole("link");
    await page.goto(`${site.origin}/families/lumma/`);
    await expect(jumps).toHaveText([
      "For researchers",
      "How we detect it",
      "Techniques",
      "Papers",
      "Sources",
    ]);
    await page.goto(`${site.origin}/families/remcos/`);
    await expect(jumps).not.toContainText(["Papers"]);
  });

  for (const width of [390, 768, 900, 1100]) {
    test(`the families table keeps its words whole at ${width} px`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await page.goto(`${site.origin}/families/`);
      const cells = ".family-table th, .family-table th a, .family-table td:not(:nth-child(3))";
      expect(await wordsOnTwoLines(page, cells)).toEqual([]);
      await expect(page.getByText("Disrupted, November 2026").first()).toBeVisible();
      await expect(page.getByText("Still sold and still active")).toHaveCount(0);
    });

    test(`the names of authors stay whole at ${width} px`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await page.goto(`${site.origin}/papers/`);
      const names = page.locator(".paper-who .name");
      await expect(names.first()).toHaveText("Ada Example,");
      const lines = await names.evaluateAll((all) =>
        all.map((name) => name.getClientRects().length),
      );
      expect(new Set(lines)).toEqual(new Set([1]));
      const paper = page.locator("#paper-early-theory");
      const [title, team] = await Promise.all(
        ["h3 a", ".name"].map((part) => paper.locator(part).first().boundingBox()),
      );
      const isBeside = (team?.x ?? 0) > (title?.x ?? 0);
      if (isBeside) expect(Math.abs((team?.y ?? 0) - (title?.y ?? 0))).toBeLessThan(10);
    });
  }

  test("a key or a command in a claim looks like code and stays text", async ({ page }) => {
    await page.goto(`${site.origin}/families/lumma/`);
    const code = page.locator(".ledger-row p code");
    await expect(code.filter({ hasText: REGISTRY_KEY })).toBeVisible();
    await expect(code.filter({ hasText: `<b>${COMMAND}</b>` })).toBeVisible();
    expect(pages.get("/families/lumma/")).not.toContain("`");
  });

  test("on a phone the sources of a step take one short line", async ({ page }) => {
    await page.setViewportSize(PHONE);
    await page.goto(`${site.origin}/guides/password-stealer/`);
    const sources = page.locator(".step .proof-list").filter({ hasText: "Example Police" }).last();
    const box = await sources.boundingBox();
    expect(box?.height).toBeLessThan(30);
    await expect(sources.locator(".publisher").first()).toHaveCSS("position", "absolute");
    await expect(sources.getByRole("link", { name: "[2] Example Police" })).toBeVisible();
  });

  test("every rule source keeps its authors behind one line", async ({ page }) => {
    await page.goto(`${site.origin}/credits/`);
    const rows = page.locator("section:has(#rules) .rows > li");
    await expect(rows.locator("details:not([open]) summary")).toHaveCount(await rows.count());
  });

  test("a claim leads to its source, and markup in it stays text", async ({ page }) => {
    await page.goto(`${site.origin}/families/lumma/`);
    const row = page.locator(".ledger-row").filter({ hasText: MARKUP });
    await expect(row).toBeVisible();
    await row.getByRole("link", { name: "[1] Example Security" }).click();
    const source = page.locator(":target");
    await expect(source).toContainText("How the sample family works");
    await expect(source.getByRole("link")).toHaveAttribute("href", "https://example.org/vendor");
  });

  test("a page says whether a person reviewed it", async ({ page }) => {
    const draftLine = page.getByText("Draft: not yet reviewed by a person.");
    await page.goto(`${site.origin}/families/lumma/`);
    await expect(draftLine).toBeVisible();
    await page.goto(`${site.origin}/families/remcos/`);
    await expect(draftLine).toHaveCount(0);
    await expect(page.getByText(/Reviewed by a person/)).toBeVisible();
  });

  test("a family names its techniques, its papers and the state of its rules", async ({ page }) => {
    await page.goto(`${site.origin}/families/lumma/`);
    await expect(page.getByRole("link", { name: "T1555.003" })).toHaveAttribute(
      "href",
      "https://attack.mitre.org/techniques/T1555/003/",
    );
    await expect(page.getByRole("link", { name: "A Study of Stealers" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "How we detect it" })).toBeVisible();
  });

  test("a family whose guide isn't written still says what to do", async ({ page }) => {
    await page.goto(`${site.origin}/families/remcos/`);
    await expect(page.getByText("disconnect the computer from the internet")).toBeVisible();
  });

  test("papers can be narrowed to a topic or a family", async ({ page }) => {
    const titles = page.locator(".paper h3");
    await page.goto(`${site.origin}/papers/`);
    await expect(titles).toHaveText(["A Study of Stealers", "An Early Theory of Viruses"]);
    await page.getByRole("link", { name: "C2 & networks" }).first().click();
    await expect(titles).toHaveText(["A Study of Stealers"]);
    await page.getByRole("link", { name: "Show all topics and families" }).click();
    await page.getByRole("link", { name: "Clop" }).first().click();
    await expect(titles).toHaveText(["A Study of Stealers"]);
  });

  test("the keyboard reaches the skip link first, then the content", async ({ page }) => {
    await page.goto(`${site.origin}/families/`);
    await page.keyboard.press("Tab");
    const skip = page.getByRole("link", { name: "Skip to content" });
    await expect(skip).toBeFocused();
    await expect(skip).toBeInViewport();
    await page.keyboard.press("Enter");
    await page.keyboard.press("Tab");
    await expect(page.getByRole("link", { name: "Steals passwords and accounts" })).toBeFocused();
  });

  test("a printed guide keeps the steps and shows the addresses", async ({ page }) => {
    await page.goto(`${site.origin}/guides/password-stealer/`);
    await page.emulateMedia({ media: "print" });
    await expect(page.getByRole("navigation", { name: "Main" })).toBeHidden();
    await expect(page.getByText("Disconnect the computer from the internet")).toBeVisible();
    const address = await page
      .getByRole("link", { name: "Sample hotline" })
      .evaluate((link) => getComputedStyle(link, "::after").content);
    expect(address).toContain("https://example.org/a");
  });
});

for (const [name, viewport] of Object.entries({ PHONE, DESKTOP })) {
  test(`axe finds nothing on any type of page (${name.toLowerCase()})`, async ({ page }) => {
    test.setTimeout(90_000);
    await page.setViewportSize(viewport);
    for (const path of oneOfEachType) {
      await page.goto(site.origin + path);
      const { violations } = await axe(page).analyze();
      expect(violations, path).toEqual([]);
    }
  });
}
