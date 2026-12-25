import { Buffer } from "node:buffer";
import { answerLookups } from "./fake-lists.ts";
import { samples } from "./samples.ts";
import { expect, type ScanPage, test } from "./scan-page.ts";

const { unknown } = samples;
const secretName = "my-private-taxes.pdf";
const ownOrigin = "http://127.0.0.1:8931";
const testBuild = "http://127.0.0.1:8933";
const cannotTell = "Couldn't analyze";
const marker = "Zq7-only-in-this-file-Xw3";

function shapesOf(secret: string): string[] {
  const aligned = [0, 1, 2].flatMap((padding) => {
    const bytes = Buffer.concat([Buffer.alloc(padding), Buffer.from(secret)]);
    return (["base64", "base64url"] as const).map((encoding) =>
      bytes.toString(encoding).slice(4, -4),
    );
  });
  const hex = Buffer.from(secret).toString("hex");
  return [secret, encodeURIComponent(secret), hex, hex.toUpperCase(), ...aligned];
}

const fetchedParts = (scan: ScanPage) =>
  scan.sent
    .map(({ url }) => new URL(url).pathname)
    .filter((path) => /\/(engine_bg|rules|catalog|result)\b/.test(path));

test("a scan sends one fingerprint and two counter words, nothing else", async ({ scan }) => {
  const counted = scan.page.waitForResponse("**/api/count");
  await scan.open();
  await scan.choose({ name: secretName, contents: unknown.contents });
  await expect(scan.heading(cannotTell)).toBeVisible();
  expect((await counted).status()).toBe(204);

  expect(scan.bodies()).toEqual([
    { path: "/api/lookup", body: { hash: unknown.sha256 } },
    { path: "/api/count", body: { verdict: "not-analyzed", type: "other" } },
  ]);
  expect(scan.sent.filter(({ url }) => new URL(url).origin !== ownOrigin)).toEqual([]);
  expect(JSON.stringify(scan.sent)).not.toContain("private-taxes");
  expect(scan.sent.map(({ url }) => url).join()).not.toContain(unknown.sha256);
});

test("no request holds the name or the contents of the file in any form", async ({ scan }) => {
  const counted = scan.page.waitForResponse("**/api/count");
  await scan.open();
  await scan.choose({ name: `${marker}.txt`, contents: `first ${marker} last` });
  await expect(scan.heading(cannotTell)).toBeVisible();
  await expect(scan.text(marker)).toBeVisible();
  await counted;
  const everything = scan.sent.map((request) => Object.values(request).join("\n")).join("\n");
  expect(everything).toContain("/api/lookup");
  for (const shape of shapesOf(marker)) expect(everything).not.toContain(shape);
});

test("nothing is stored on the device", async ({ scan }) => {
  await scan.open();
  await scan.choose({ name: secretName, contents: unknown.contents });
  await expect(scan.heading(cannotTell)).toBeVisible();
  expect(await scan.page.context().cookies()).toEqual([]);
  expect(
    await scan.page.evaluate(async () => ({
      local: localStorage.length,
      session: sessionStorage.length,
      databases: (await indexedDB.databases()).length,
      url: location.href,
    })),
  ).toEqual({ local: 0, session: 0, databases: 0, url: `${ownOrigin}/` });
});

test.describe("with a test engine", () => {
  test.use({ baseURL: testBuild });

  test("the engine loads when the picker is touched, not with the page", async ({ scan }) => {
    await scan.open();
    expect(fetchedParts(scan)).toEqual([]);
    await scan.page.getByLabel("Choose a file").focus();
    await expect.poll(() => fetchedParts(scan).length).toBe(4);
  });

  test("Offline check sends nothing after the scanner has loaded", async ({ scan }) => {
    await answerLookups(scan);
    await scan.open();
    await scan.page.getByLabel("Offline check: send nothing").check();
    await expect.poll(() => fetchedParts(scan).length).toBe(4);
    await scan.everythingLoaded();
    const before = scan.sent.length;
    await scan.page.context().setOffline(true);
    await scan.choose({ name: secretName, contents: "stealer" });
    await expect(scan.heading("Malicious")).toBeVisible();
    await expect(scan.text("Offline check is on")).toBeVisible();
    await scan.page.getByRole("button", { name: "Show the proof" }).click();
    await scan.page.getByRole("button", { name: /JSON/ }).click();
    await scan.page.waitForTimeout(1_000);
    expect(scan.sent.slice(before)).toEqual([]);
  });

  test("a full scan counts only the verdict and the kind of file", async ({ scan }) => {
    await answerLookups(scan);
    await scan.open();
    await scan.choose({ name: secretName, contents: "stealer" });
    await expect(scan.heading("Malicious")).toBeVisible();
    expect(scan.bodies()).toEqual([
      { path: "/api/lookup", body: { hash: expect.stringMatching(/^[0-9a-f]{64}$/) } },
      { path: "/api/count", body: { verdict: "malicious", type: "pe" } },
    ]);
    expect(JSON.stringify(scan.sent)).not.toContain("private-taxes");
  });
});
