import { readFile } from "node:fs/promises";
import type { Order } from "./fake-engine.ts";
import { answerLookups } from "./fake-lists.ts";
import { expect, type ScanPage, START_TITLE, test } from "./scan-page.ts";

test.use({ baseURL: "http://127.0.0.1:8933" });

const showProof = "Show the proof";

async function check(scan: ScanPage, scenario: Order, name = "setup.exe") {
  await answerLookups(scan);
  await scan.open();
  await scan.drop({ name, contents: scenario });
  await expect(scan.page.locator(".result-answer h1")).toBeFocused();
}

const boxOf = async (scan: ScanPage, selector: string) => {
  const box = await scan.page.locator(selector).first().boundingBox();
  if (!box) throw new Error(`${selector} isn't on the page`);
  return box;
};

const verdicts: [Order, string][] = [
  ["stealer", "Malicious"],
  ["macroDocument", "Suspicious"],
  ["signedProgram", "No known threats found"],
  ["lockedDocument", "Couldn't analyze"],
];

for (const [scenario, title] of verdicts) {
  test(`"${title}" passes accessibility checks at full width and at 320 px`, async ({ scan }) => {
    await check(scan, scenario);
    await expect(scan.heading(title)).toBeFocused();
    await scan.expectAccessible();
    const proof = scan.page.getByRole("button", { name: showProof });
    if (await proof.isVisible()) await proof.click();
    await scan.expectAccessible();
    await scan.page.setViewportSize({ width: 320, height: 640 });
    await scan.expectAccessible();
  });
}

test("the proof lines up beside its reason, and under it on a phone", async ({ scan }) => {
  await check(scan, "stealer");
  await expect(scan.page.getByText("Example_Lumma_Decoder")).toHaveCount(1);
  const toggle = scan.page.getByRole("button", { name: showProof });
  await toggle.scrollIntoViewIfNeeded();
  await toggle.focus();
  const before = await toggle.boundingBox();
  await scan.page.keyboard.press("Enter");

  const hide = scan.page.getByRole("button", { name: "Hide the proof" });
  await expect(hide).toBeFocused();
  expect((await hide.boundingBox())?.y).toBeCloseTo(before?.y ?? Number.NaN, 0);
  const claim = await boxOf(scan, ".reasons .claim");
  const evidence = await boxOf(scan, ".reasons .evidence");
  expect(evidence.y).toBeCloseTo(claim.y, 0);
  expect(evidence.x).toBeGreaterThan(claim.x + claim.width);

  await scan.page.setViewportSize({ width: 390, height: 800 });
  const narrowClaim = await boxOf(scan, ".reasons .claim");
  const narrowEvidence = await boxOf(scan, ".reasons .evidence");
  expect(narrowEvidence.x).toBeCloseTo(narrowClaim.x, 0);
  expect(narrowEvidence.y).toBeGreaterThanOrEqual(narrowClaim.y + narrowClaim.height);

  await hide.click();
  await expect(scan.page.locator(".evidence")).toHaveCount(0);
});

test("the proof of a rule names its author, source, license and bytes", async ({ scan }) => {
  await check(scan, "stealer");
  await scan.page.getByRole("button", { name: showProof }).click();
  const evidence = scan.page.locator(".evidence").first();
  await expect(evidence).toContainText("Example_Lumma_Decoder");
  await expect(evidence).toContainText(
    "Written by A. Researcher, from Example rules, license MIT.",
  );
  await expect(evidence).toContainText("$decoder at 0x1200");
  await expect(evidence).toContainText("8b 45 fc 33 d2 b9 1a 00");
  const link = evidence.getByRole("link", { name: "Read the rule" }).first();
  await expect(link).toHaveAttribute("href", "https://rules.example/lumma.yar");
  await expect(link).toHaveAttribute("rel", "noreferrer");
});

test("the result links to the family, the guide and VirusTotal", async ({ scan }) => {
  await check(scan, "stealer");
  const link = (name: RegExp) => scan.page.getByRole("link", { name }).first();
  await expect(link(/What Lumma does/)).toHaveAttribute("href", "/families/lumma/");
  await expect(link(/our guide for stolen passwords/)).toHaveAttribute(
    "href",
    "/guides/password-stealer/",
  );
  await expect(link(/on VirusTotal/)).toHaveAttribute(
    "href",
    /^https:\/\/www\.virustotal\.com\/gui\/file\/[0-9a-f]{64}$/,
  );
  await expect(scan.text("shows VirusTotal the file's fingerprint")).toBeVisible();
});

test("the steps name the address to open on a phone before the connection is cut", async ({
  scan,
}) => {
  await check(scan, "stealer");
  const steps = scan.page.locator(".next li");
  const texts = await steps.allTextContents();
  const guide = texts.findIndex((text) =>
    text.includes("127.0.0.1:8933/guides/password-stealer/ Then go on here."),
  );
  expect(guide).toBeGreaterThan(0);
  expect(texts.findIndex((text) => text.includes("off the internet"))).toBeGreaterThan(guide);
});

test("a list's reaction can be proven even when nothing else was found", async ({ scan }) => {
  await answerLookups(scan, {
    yaraify: { status: "listed", clamav: [], rules: ["Hunting_Rule_Of_A_Researcher"] },
  });
  await scan.open();
  await scan.drop({ name: "setup.exe", contents: "signedProgram" });
  await expect(scan.heading("No known threats found")).toBeVisible();
  await expect(scan.page.getByText("Hunting_Rule_Of_A_Researcher")).toHaveCount(0);
  await scan.page.getByRole("button", { name: showProof }).click();
  await expect(scan.text("Hunting_Rule_Of_A_Researcher")).toBeVisible();
});

test("a result says where to go when it seems wrong", async ({ scan }) => {
  await check(scan, "stealer");
  for (const [name, href] of [
    [/Tell us about a wrong result/, "/disputes/"],
    [/how the scanner decides/, "/how-it-works/"],
  ] as const) {
    const link = scan.page.locator(".second-opinion").getByRole("link", { name });
    await expect(link).toHaveAttribute("href", href);
    await expect(link).toHaveAttribute("target", "_blank");
  }
});

test("a table can be copied as text, and a short one doesn't scroll in a box", async ({
  scan,
  context,
}) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await check(scan, "stealer");
  const section = scan.page.locator("#found-sections");
  await section.getByRole("button", { name: "Copy as text" }).click();
  await expect(section.getByText("Copied", { exact: true })).toBeVisible();
  const [heads = "", first = ""] = (
    await scan.page.evaluate(() => navigator.clipboard.readText())
  ).split("\n");
  expect(heads.split("\t").length).toBeGreaterThan(3);
  expect(first).toContain(".text\t");
  const table = scan.page.getByRole("region", { name: "Sections" });
  await expect(table).toHaveCSS("max-height", "none");
});

test("a printed result is dark on white, without buttons or the long lists", async ({ scan }) => {
  await check(scan, "stealer");
  await scan.page.emulateMedia({ media: "print" });
  await expect(scan.page.locator(".result-answer")).toHaveCSS("color", "rgb(0, 0, 0)");
  await expect(scan.page.locator(".result-answer")).toHaveCSS(
    "background-color",
    "rgba(0, 0, 0, 0)",
  );
  await expect(scan.page.locator("#scanner button:visible")).toHaveCount(0);
  await expect(scan.page.locator(".found-index, #found-strings")).toHaveCount(2);
  await expect(scan.page.locator(".found-index")).toBeHidden();
  await expect(scan.page.locator("#found-strings")).toBeHidden();
  await expect(scan.page.locator("#found-fingerprints")).toBeVisible();
});

test("a file without addresses gets no warning about addresses", async ({ scan }) => {
  await check(scan, "signedProgram");
  await expect(scan.text("Your browser writes the files, so nothing is sent.")).toBeVisible();
  await expect(scan.page.getByText("real, working addresses. Don't open")).toHaveCount(0);
});

test("both exports are saved with real addresses, and the page says so", async ({ scan }) => {
  await check(scan, "stealer");
  await expect(scan.text("Both files hold real, working addresses.")).toBeVisible();
  const save = async (name: RegExp) => {
    const [download] = await Promise.all([
      scan.page.waitForEvent("download"),
      scan.page.getByRole("button", { name }).click(),
    ]);
    const text = await readFile(await download.path(), "utf8");
    return { name: download.suggestedFilename(), text };
  };
  const report = await save(/JSON/);
  expect(report.name).toMatch(/\.json$/);
  expect(JSON.parse(report.text)).toMatchObject({ verdict: { level: "malicious" } });
  const bundle = await save(/STIX/);
  expect(JSON.parse(bundle.text)).toMatchObject({ type: "bundle" });
  for (const { text } of [report, bundle]) expect(text).toContain("https://panel.example/api");
});

test("addresses are defanged on the page and copied either way", async ({ scan, context }) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await check(scan, "stealer");
  const section = scan.page.locator("#found-indicators");
  await expect(section).toContainText("hxxps://panel[.]example/api");
  await expect(section).not.toContainText("https://panel.example/api");
  const copied = async (name: string) => {
    await section.getByRole("button", { name }).click();
    await expect(section.getByText("Copied", { exact: true })).toBeVisible();
    return scan.page.evaluate(() => navigator.clipboard.readText());
  };
  expect(await copied("Copy as shown")).toContain("hxxps://panel[.]example/api");
  await scan.page.keyboard.press("Tab");
  expect(await copied("Copy real, working addresses")).toContain("https://panel.example/api");
});

test("20,000 strings are paged, searched and filtered without freezing", async ({ scan }) => {
  await check(scan, "manyStrings");
  const strings = scan.page.locator("#found-strings");
  const count = strings.locator(".pager").getByRole("status");
  await expect(strings).toContainText("412,093 pieces of text");
  await expect(count).toHaveText("1 to 200 of 20,000");
  await expect(strings.locator("tbody tr")).toHaveCount(200);
  await strings.getByRole("button", { name: /^Next 200/ }).click();
  await expect(count).toHaveText("201 to 400 of 20,000");
  await expect(strings.locator("tbody tr").first()).toContainText("example string 200");
  await strings.getByLabel("Encoding").selectOption("UTF-16");
  await expect(count).toHaveText("1 to 200 of 4,000");
  await strings.getByLabel("Encoding").selectOption("All");

  const slowest = await scan.page.evaluate(async () => {
    const field = document.querySelector<HTMLInputElement>("#found-strings input[type=search]");
    if (!field) throw new Error("no search field");
    const times: number[] = [];
    for (const query of ["e", "example string 1", "example string 19999"]) {
      const start = performance.now();
      field.value = query;
      field.dispatchEvent(new InputEvent("input", { bubbles: true }));
      await new Promise((resolve) => requestAnimationFrame(() => setTimeout(resolve)));
      times.push(performance.now() - start);
    }
    return Math.max(...times);
  });
  expect(slowest).toBeLessThan(400);
  await expect(count).toHaveText("1 to 1 of 1");
  await strings.getByLabel("Search the text").fill("nothing like this");
  await expect(count).toHaveText("Nothing matches");
});

test("many rule matches come 50 at a time", async ({ scan }) => {
  await check(scan, "manyRules");
  await expect(scan.text("120 rules we haven't tested yet matched.")).toBeVisible();
  const rules = scan.page.locator("#found-rules");
  await expect(rules.locator(".rule")).toHaveCount(50);
  await rules.getByRole("button", { name: /^Next 50/ }).click();
  await rules.getByRole("button", { name: /^Next 50/ }).click();
  await expect(rules.getByRole("status")).toHaveText("101 to 120 of 120");
  await expect(rules.locator(".rule")).toHaveCount(20);
});

test("hostile names and contents stay text", async ({ scan }) => {
  await scan.page.setViewportSize({ width: 320, height: 640 });
  await check(
    scan,
    "hostileNames",
    `<img src=x onerror=alert(1)>\u202Efdp.${"long".repeat(50)}.exe`,
  );
  await expect(scan.text("<img src=x onerror=alert(1)>[U+202E]fdp.")).toBeVisible();
  await scan.page.getByRole("button", { name: showProof }).click();
  await expect(scan.page.locator("#scanner img, #scanner script")).toHaveCount(0);
  const places = await scan.page
    .locator("#scanner a")
    .evaluateAll((links) =>
      links.map((link) => new URL((link as HTMLAnchorElement).href).protocol),
    );
  expect(new Set(places)).toEqual(new Set(["http:", "https:"]));
  await scan.expectAccessible();
});

test("the keyboard reaches every step in reading order", async ({ scan }) => {
  await check(scan, "stealer");
  const next = async () => {
    await scan.page.keyboard.press("Tab");
    return scan.page.evaluate(() => document.activeElement?.textContent?.trim() ?? "");
  };
  expect(await next()).toContain("What Lumma does");
  expect(await next()).toBe("Check another file");
  expect(await next()).toContain("guide for stolen passwords");
  expect(await next()).toBe(showProof);
  await scan.page.getByRole("button", { name: "Check another file" }).press("Enter");
  await expect(scan.heading(START_TITLE)).toBeFocused();
});

test("wide tables scroll inside themselves on a phone and take the keyboard", async ({ scan }) => {
  await scan.page.setViewportSize({ width: 320, height: 640 });
  await check(scan, "stealer");
  const table = scan.page.getByRole("region", { name: "Sections" });
  await expect(table).toHaveAttribute("tabindex", "0");
  await table.focus();
  await scan.page.keyboard.press("ArrowRight");
  await expect.poll(() => table.evaluate((element) => element.scrollLeft)).toBeGreaterThan(0);
});
