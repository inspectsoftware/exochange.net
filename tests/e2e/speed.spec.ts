import { existsSync } from "node:fs";
import { windowsProgram } from "./samples.ts";
import { expect, test } from "./scan-page.ts";

const engineBuilt = existsSync("site/src/engine/generated/manifest.json");
const TIMES_SLOWER_LAPTOP = 4;

test.skip(!engineBuilt && !process.env.EXOCHANGE_RELEASE, "the engine isn't built here");

test("a 10 MB program shows its hashes in 1 second and ends in 10 on a slow laptop", async ({
  scan,
}) => {
  await scan.open();
  await scan.touchPicker();
  const timing = scan.page.evaluate(() => {
    const { promise, resolve } = Promise.withResolvers<{ hashes: number; result: number }>();
    let start = 0;
    let hashes = 0;
    const since = () => performance.now() - start;
    addEventListener(
      "change",
      () => {
        start = performance.now();
      },
      { capture: true, once: true },
    );
    new MutationObserver(() => {
      if (hashes === 0 && document.querySelector(".progress dd")) hashes = since();
      if (document.querySelector(".result-answer")) resolve({ hashes, result: since() });
    }).observe(document.body, { childList: true, subtree: true });
    return promise;
  });
  await scan.page.getByLabel("Choose a file").setInputFiles({
    name: "program.exe",
    mimeType: "application/octet-stream",
    buffer: windowsProgram(10),
  });
  const { hashes, result } = await timing;
  console.log(`10 MB: hashes in ${Math.round(hashes)} ms, result in ${Math.round(result)} ms`);
  expect(hashes * TIMES_SLOWER_LAPTOP).toBeLessThan(1_000);
  expect(result * TIMES_SLOWER_LAPTOP).toBeLessThan(10_000);
  await expect(scan.heading("Couldn't analyze")).toHaveCount(0);
  const sections = scan.page.getByRole("region", { name: "Sections" });
  await expect(sections.locator("tbody tr")).toHaveCount(1);
  await expect(sections).toContainText(".text");
});
