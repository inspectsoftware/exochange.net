import type { Page } from "@playwright/test";
import { samples } from "./samples.ts";
import { expect, START_TITLE, test } from "./scan-page.ts";

const LONGEST_OPENER_MS = 900;
const WHILE_THE_CUBE_IS_BUILT_MS = 200;

const groundOf = (page: Page) =>
  page.locator(".top").evaluate((top) => getComputedStyle(top, "::before").visibility);

const movingIn = (page: Page, place: string) =>
  page
    .locator(place)
    .evaluate(
      (element) =>
        element.getAnimations({ subtree: true }).filter(({ playState }) => playState === "running")
          .length,
    );

const openAgainAndStopAt = (page: Page, time: number) =>
  page.locator(".top").evaluate((top, stopAt) => {
    top.classList.remove("opens");
    top.getBoundingClientRect();
    top.classList.add("opens");
    const parts = top.getAnimations({ subtree: true });
    for (const part of parts) {
      part.pause();
      part.currentTime = stopAt;
    }
    return Math.max(...parts.map(({ effect }) => Number(effect?.getComputedTiming().endTime)));
  }, time);

test("the opener is short and a click goes through it", async ({ scan }) => {
  await scan.open();
  const end = await openAgainAndStopAt(scan.page, WHILE_THE_CUBE_IS_BUILT_MS);
  expect(end).toBeGreaterThan(WHILE_THE_CUBE_IS_BUILT_MS);
  expect(end).toBeLessThanOrEqual(LONGEST_OPENER_MS);
  expect(await groundOf(scan.page)).toBe("visible");
  const picker = scan.page.waitForEvent("filechooser");
  await scan.page.locator(".start").getByText("Choose a file", { exact: true }).click();
  await picker;
});

test("a file chosen during the opener is checked, and the opener never comes back", async ({
  scan,
}) => {
  await scan.page.goto("/");
  await scan.choose({ name: "setup.exe", contents: samples.unknown.contents });
  await scan.page.getByRole("button", { name: "Check another file" }).click();
  await expect(scan.heading(START_TITLE)).toBeFocused();
  expect(await groundOf(scan.page)).toBe("hidden");
  expect(await movingIn(scan.page, ".top")).toBe(0);
});

test("the cube works while a file is checked and stops with it", async ({ scan }) => {
  await scan.open();
  await scan.choose({ name: "setup.exe", contents: samples.slow.contents });
  await expect(scan.heading("Checking")).toBeVisible();
  expect(await movingIn(scan.page, ".progress .cube")).toBe(5);
  await scan.page.getByRole("button", { name: "Stop" }).click();
  await expect(scan.heading(START_TITLE)).toBeFocused();
  await expect(scan.page.locator(".working")).toHaveCount(0);
});

test.describe("with reduced motion", () => {
  test.use({ contextOptions: { reducedMotion: "reduce" } });

  test("nothing opens and the cube beside a scan stands still", async ({ scan }) => {
    await scan.page.goto("/");
    expect(await groundOf(scan.page)).toBe("hidden");
    expect(await movingIn(scan.page, ".top")).toBe(0);
    await scan.choose({ name: "setup.exe", contents: samples.slow.contents });
    await expect(scan.page.locator(".progress .cube")).toBeVisible();
    expect(await movingIn(scan.page, ".progress .cube")).toBe(0);
  });
});

test.describe("without JavaScript", () => {
  test.use({ javaScriptEnabled: false });

  test("the opener ends by itself", async ({ page }) => {
    await page.goto("/");
    await expect.poll(() => groundOf(page)).toBe("hidden");
    await expect(page.getByRole("heading", { name: START_TITLE })).toBeVisible();
  });
});

test("the link beside the cube is called exochange", async ({ page }) => {
  for (const path of ["/", "/families/", "/guides/"]) {
    await page.goto(path);
    const home = page.getByRole("link", { name: "exochange", exact: true });
    await expect(home.locator(".cube"), path).toBeVisible();
  }
});

test("every icon and the shared picture arrive with the right type", async ({ page, request }) => {
  await page.goto("/");
  const addresses = await page
    .locator('link[rel*="icon"], link[rel="manifest"], meta[property="og:image"]')
    .evaluateAll((all) =>
      all.map((each) => each.getAttribute("href") ?? each.getAttribute("content") ?? ""),
    );
  const types: Record<string, string> = {};
  for (const address of addresses) {
    const { pathname } = new URL(address, "https://exochange.net");
    const response = await request.get(pathname);
    expect(response.status(), pathname).toBe(200);
    types[pathname] = response.headers()["content-type"] ?? "";
  }
  expect(types).toEqual({
    "/favicon.ico": expect.stringMatching(/^image\/(x-icon|vnd\.microsoft\.icon)/),
    "/favicon.svg": "image/svg+xml",
    "/apple-touch-icon.png": "image/png",
    "/manifest.webmanifest": expect.stringContaining("application/manifest+json"),
    "/share.png": "image/png",
  });
});
