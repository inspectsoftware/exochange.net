import { existsSync } from "node:fs";
import type { Route } from "@playwright/test";
import { answerLookups } from "./fake-lists.ts";
import { samples, windowsProgram } from "./samples.ts";
import { expect, type ScanPage, test } from "./scan-page.ts";

const testBuild = "http://127.0.0.1:8933";
const engineBuilt = existsSync("site/src/engine/generated/manifest.json");
const cannotTell = "Couldn't analyze";

test("without JavaScript the page says what is missing", async ({ browser }) => {
  const page = await browser.newPage({ javaScriptEnabled: false });
  await page.goto("/");
  const explanation = page.locator("noscript p");
  await expect(explanation).toBeVisible();
  expect(await explanation.innerText()).toContain("it needs JavaScript");
  await page.close();
});

test("when the page's script doesn't load the page says what to do", async ({ page }) => {
  await page.route("**/_astro/index*.js", (route) => route.abort());
  await page.goto("/");
  await expect(page.getByText("If this text stays here")).toBeVisible();
});

test("the loading text goes away with the scanner's first view", async ({ scan }) => {
  await scan.open();
  await expect(scan.page.getByText("If this text stays here")).toHaveCount(0);
  await expect(scan.page.getByRole("heading", { level: 1 })).toHaveCount(1);
});

test("a browser without the newest functions can still check a file", async ({ scan }) => {
  await scan.page.addInitScript(() => {
    for (const [owner, name] of [
      [Promise, "withResolvers"],
      [AbortSignal, "any"],
      [Map, "groupBy"],
    ] as const) {
      Reflect.deleteProperty(owner, name);
    }
  });
  await scan.open();
  await scan.choose({ name: "setup.exe", contents: samples.flagged.contents });
  await expect(scan.heading("Suspicious")).toBeVisible();
});

test.describe("with a test engine", () => {
  test.use({ baseURL: testBuild });

  test.beforeEach(async ({ scan }) => answerLookups(scan));

  const drop = (scan: ScanPage, contents: string, name = "setup.exe") =>
    scan.drop({ name, contents });

  const countOf = (scan: ScanPage) =>
    scan.bodies().flatMap(({ path, body }) => (path === "/api/count" ? [body] : []));

  test("when WebAssembly is blocked the page names the cause", async ({ page }) => {
    const withoutWasm = async (route: Route) => {
      const response = await route.fetch();
      const headers = response.headers();
      const policy = headers["content-security-policy"]?.replace(" 'wasm-unsafe-eval'", "") ?? "";
      await route.fulfill({ response, headers: { ...headers, "content-security-policy": policy } });
    };
    await page.route(`${testBuild}/`, withoutWasm);
    await page.route("**/scan.worker*", withoutWasm);
    await page.goto("/");
    await page.getByLabel("Choose a file").setInputFiles({
      name: "setup.exe",
      mimeType: "application/octet-stream",
      buffer: Buffer.from(samples.unknown.contents),
    });
    await expect(page.getByText("This browser can't run our scanner")).toBeVisible();
    await expect(page.getByText(samples.unknown.sha256)).toBeVisible();
    await expect(page.getByText("No malware list we asked has seen this file.")).toBeVisible();
  });

  test("a scan that hangs ends after 60 seconds and keeps what it has", async ({ scan }) => {
    await scan.page.clock.install();
    await scan.open();
    await drop(scan, "hang stealer");
    const steps = scan.page.locator(".progress-steps li");
    await expect(steps.filter({ hasText: "Comparing with malware rules" })).toContainText(
      "Working",
    );
    await expect(steps.filter({ hasText: "Looking inside" })).toContainText("Done");
    await scan.expectAccessible();
    await scan.page.clock.fastForward(61_000);
    await expect(scan.heading(cannotTell)).toBeFocused();
    await expect(scan.text("took more than a minute")).toBeVisible();
    await expect(scan.page.getByText("Stopped, out of time")).toHaveCount(2);
    await expect(scan.page.locator("#found-imports")).toBeVisible();
    expect(countOf(scan)).toEqual([{ verdict: "not-analyzed", type: "pe" }]);
  });

  for (const [order, finding] of [
    ["crash stealer", "#found-imports"],
    ["nonsense", ".checks .facts"],
  ] as const) {
    test(`an engine that ends with ${order} never reassures`, async ({ scan }) => {
      await scan.open();
      await drop(scan, order);
      await expect(scan.heading(cannotTell)).toBeVisible();
      await expect(scan.text("Our scanner crashed on this file")).toBeVisible();
      await expect(scan.page.locator(finding)).toBeVisible();
      expect(scan.complaints.length).toBeGreaterThan(0);
      scan.complaints.length = 0;
      await drop(scan, "signedProgram", "next.exe");
      await expect(scan.heading("No known threats found")).toBeVisible();
      await expect.poll(() => scan.page.workers().length).toBe(0);
    });
  }

  test("a second file and the stop button both end a running scan", async ({ scan }) => {
    await scan.open();
    await drop(scan, "hang", "first.exe");
    await expect(scan.text("first.exe")).toBeVisible();
    await drop(scan, "hang", "second.exe");
    await expect(scan.text("second.exe")).toBeVisible();
    await expect.poll(() => scan.page.workers().length).toBe(1);
    await scan.page.getByRole("button", { name: "Stop" }).click();
    await expect(scan.heading("Is this file malware?")).toBeFocused();
    await expect.poll(() => scan.page.workers().length).toBe(0);
    expect(countOf(scan)).toEqual([]);
  });

  test("a slow download ends the wait, and goes on for the next try", async ({ scan }) => {
    let requests = 0;
    const arrived = Promise.withResolvers<void>();
    await scan.page.route("**/rules*.bin", async (route) => {
      requests += 1;
      await arrived.promise;
      await route.continue();
    });
    await scan.page.clock.install();
    await scan.open();
    await drop(scan, "stealer");
    await expect(scan.page.locator(".progress dd").first()).toBeVisible();
    await scan.page.clock.fastForward(61_000);
    await expect(scan.heading(cannotTell)).toBeFocused();
    await expect(scan.text("The scanner is still loading.")).toBeVisible();
    await expect(scan.text("No malware list we asked has seen this file.")).toBeVisible();
    arrived.resolve();
    await drop(scan, "stealer");
    await expect(scan.heading("Malicious")).toBeVisible();
    expect(requests).toBe(1);
  });

  test("a scanner that can't start doesn't blame the file and still asks the lists", async ({
    scan,
  }) => {
    await scan.page.route("**/scan.worker*", (route) => route.abort());
    await scan.open();
    await drop(scan, samples.unknown.contents);
    await expect(scan.heading(cannotTell)).toBeVisible();
    await expect(scan.text("Part of our scanner didn't load")).toBeVisible();
    await expect(scan.text("No malware list we asked has seen this file.")).toBeVisible();
    await expect(scan.page.getByText(samples.unknown.sha256)).toBeVisible();
    expect(scan.bodies()[0]).toEqual({
      path: "/api/lookup",
      body: { hash: samples.unknown.sha256 },
    });
    scan.complaints.length = 0;
  });

  test("a mistake in our own code isn't called a connection problem", async ({ scan }) => {
    await scan.page.route("**/result*.js", (route) =>
      route.fulfill({
        contentType: "text/javascript",
        body: `export const concludeFile = () => { throw new Error("our own mistake"); };`,
      }),
    );
    await scan.open();
    await drop(scan, "stealer");
    await expect(scan.text("Something went wrong on our side")).toBeVisible();
    expect(scan.complaints.join()).toContain("our own mistake");
    scan.complaints.length = 0;
  });

  test("a result that can't be drawn still shows the answer and a way back", async ({ scan }) => {
    const conclusion = { result: { level: "malicious", title: "Malicious", summary: "It is." } };
    await scan.page.route("**/result*.js", (route) =>
      route.fulfill({
        contentType: "text/javascript",
        body: `export const concludeFile = () => (${JSON.stringify(conclusion)});
          export const ResultPage = () => { throw new Error("our page broke"); };`,
      }),
    );
    await scan.open();
    await drop(scan, "stealer");
    await expect(scan.heading("Malicious")).toBeFocused();
    await expect(scan.text("Our page couldn't show the rest of the result.")).toBeVisible();
    expect(scan.complaints.join()).toContain("our page broke");
    scan.complaints.length = 0;
    await scan.page.getByRole("button", { name: "Check another file" }).click();
    await expect(scan.heading("Is this file malware?")).toBeFocused();
  });

  test("a blocked counter doesn't touch the result", async ({ scan }) => {
    await scan.page.route("**/api/count", (route) => route.abort());
    await scan.open();
    await drop(scan, "stealer");
    await expect(scan.heading("Malicious")).toBeVisible();
    await expect(scan.page.locator("#found-imports")).toBeVisible();
    scan.complaints.length = 0;
  });

  test("an archive asks to unpack it and check what is inside", async ({ scan }) => {
    await scan.open();
    await drop(scan, "archive", "files.zip");
    await expect(scan.heading(cannotTell)).toBeVisible();
    await expect(scan.text("Unpack it and scan what's inside, without opening it.")).toBeVisible();
    expect(countOf(scan)).toEqual([{ verdict: "not-analyzed", type: "archive" }]);
  });

  test("a changed engine file is loaded again once, then left out", async ({ scan }) => {
    let requests = 0;
    await scan.page.route("**/rules*.bin", (route) => {
      requests += 1;
      return route.fulfill({ body: "tampered!!" });
    });
    await scan.open();
    await drop(scan, "signedProgram");
    await expect(scan.heading(cannotTell)).toBeVisible();
    await expect(scan.text("Part of our scanner didn't load")).toBeVisible();
    await expect(scan.text("No malware list we asked has seen this file.")).toBeVisible();
    expect(requests).toBe(2);

    await scan.page.unroute("**/rules*.bin");
    await drop(scan, "signedProgram");
    await expect(scan.heading("No known threats found")).toBeVisible();
  });

  test("a result page that doesn't load is explained", async ({ scan }) => {
    await scan.page.route("**/result*.js", (route) => route.abort());
    await scan.open();
    await drop(scan, "stealer");
    await expect(scan.text("Part of this page didn't load.")).toBeVisible();
    await expect(scan.heading("Is this file malware?")).toBeFocused();
    scan.complaints.length = 0;
  });

  test("a busy lookup doesn't stop the scan", async ({ scan }) => {
    await scan.page.route("**/api/lookup", (route) => route.fulfill({ status: 429, json: {} }));
    await scan.open();
    await drop(scan, "stealer");
    await expect(scan.heading("Malicious")).toBeVisible();
    await expect(scan.text("The lookup is busy")).toBeVisible();
    scan.complaints.length = 0;
  });

  test("a file over 2 GB is refused before it is read", async ({ scan }) => {
    await scan.open();
    await scan.dropFileOfSize("huge.iso", 2_049);
    await expect(scan.text("This file is over 2 GB")).toBeVisible();
    expect(scan.bodies().map(({ path }) => path)).not.toContain("/api/lookup");
  });

  test.describe("on a phone", () => {
    test.use({ hasTouch: true, isMobile: true, viewport: { width: 390, height: 800 } });

    test("a file over 32 MB gets its fingerprints and a lookup only", async ({ scan }) => {
      await scan.open();
      await scan.dropFileOfSize("big.exe", 33);
      await expect(scan.heading(cannotTell)).toBeVisible();
      await expect(scan.text("too big for us to look inside")).toBeVisible();
      await expect(scan.text("No malware list we asked has seen this file.")).toBeVisible();
      await expect(scan.page.locator(".checks .facts dd")).toHaveCount(3);
      await expect(scan.page.locator("#everything")).toHaveCount(0);
    });

    test("the start page doesn't tell a phone to drop a file", async ({ scan }) => {
      await scan.open();
      await expect(scan.text("Any type, up to 2 GB.")).toBeVisible();
      await expect(scan.page.getByText("Or drop it anywhere")).toBeHidden();
    });
  });
});

test.describe("with the real engine", () => {
  test.skip(!engineBuilt && !process.env.EXOCHANGE_RELEASE, "the engine isn't built here");
  test.setTimeout(90_000);

  test("a scan finishes when the connection drops after loading", async ({ scan }) => {
    await scan.open();
    await scan.touchPicker();
    await scan.page.context().setOffline(true);
    await scan.page.getByLabel("Choose a file").setInputFiles({
      name: "program.exe",
      mimeType: "application/octet-stream",
      buffer: windowsProgram(1),
    });
    await expect(scan.page.locator("#found-sections")).toBeVisible({ timeout: 30_000 });
    await expect(scan.text("The lookup didn't answer.")).toBeVisible();
    scan.complaints.length = 0;
  });
});
