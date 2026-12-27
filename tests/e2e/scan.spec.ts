import { samples } from "./samples.ts";
import { expect, START_TITLE, test } from "./scan-page.ts";

const { unknown, flagged, published, slow } = samples;
const cannotTell = "Couldn't analyze";

test("dropping a file shows its fingerprints and moves focus to the verdict", async ({ scan }) => {
  await scan.open();
  await scan.drop({ name: "notes.txt", contents: unknown.contents });
  await expect(scan.heading(cannotTell)).toBeFocused();
  for (const hash of [unknown.md5, unknown.sha1, unknown.sha256]) {
    await expect(scan.page.getByText(hash, { exact: true })).toBeVisible();
  }
  await expect(scan.text("No malware list we asked has seen this file.")).toBeVisible();
});

test("a pasted file is checked", async ({ scan }) => {
  await scan.open();
  await scan.paste("body", { file: { name: "pasted.txt", contents: unknown.contents } });
  await expect(scan.heading(cannotTell)).toBeFocused();
  await expect(scan.text("pasted.txt")).toBeVisible();
});

test("pasted text starts no scan, even when it carries a picture", async ({ scan }) => {
  await scan.open();
  const picture = { name: "image.png", contents: "a picture of the text" };
  await scan.paste("body", { file: picture, text: "copied from a document" });
  await scan.paste("#hash", { file: picture });
  await scan.page.waitForTimeout(300);
  await expect(scan.heading(START_TITLE)).toBeVisible();
  await expect(scan.page.getByText("image.png")).toHaveCount(0);
});

test("a dropped folder asks for a file and keeps the result", async ({ scan }) => {
  await scan.open();
  await scan.dropFolder();
  await expect(scan.page.getByRole("alert").filter({ hasText: "That is a folder." })).toBeVisible();
  await scan.page.reload();
  await scan.choose({ name: "notes.txt", contents: unknown.contents });
  await expect(scan.heading(cannotTell)).toBeVisible();
  await scan.dropFolder();
  await expect(scan.page.getByRole("alert").filter({ hasText: "That is a folder." })).toBeVisible();
  await expect(scan.text("notes.txt")).toBeVisible();
  await scan.heading(cannotTell).click();
  await expect(scan.page.getByText("That is a folder.")).toHaveCount(0);
});

test("dragging a file shows where it can go", async ({ scan }) => {
  await scan.open();
  await scan.page.evaluate(() => {
    const dataTransfer = new DataTransfer();
    dataTransfer.items.add(new File(["x"], "x.txt"));
    document.body.dispatchEvent(new DragEvent("dragover", { dataTransfer, bubbles: true }));
  });
  await expect(scan.text("Drop the file to check it")).toBeVisible();
  await expect(scan.page.locator(".dragging")).toHaveCSS("outline-style", "solid");
});

test("the bar that stays on screen opens the file picker, and both ways lead to the top", async ({
  scan,
}) => {
  const { page } = scan;
  await scan.open();
  const bar = page.locator(".dock");
  await expect(bar).toHaveCount(0);
  await page.locator("footer").scrollIntoViewIfNeeded();
  const picking = page.waitForEvent("filechooser");
  await bar.getByRole("button", { name: "Choose a file" }).click();
  await (await picking).setFiles({
    name: "notes.txt",
    mimeType: "text/plain",
    buffer: Buffer.from(unknown.contents),
  });
  await expect(scan.heading(cannotTell)).toBeInViewport();
  await expect(bar).toHaveCount(0);
  await page.getByRole("button", { name: "Check another file" }).click();
  await expect(scan.heading(START_TITLE)).toBeFocused();
  await expect(scan.heading(START_TITLE)).toBeInViewport();
});

test("the back button returns from a result to the start", async ({ scan }) => {
  await scan.open();
  await scan.choose({ name: "notes.txt", contents: unknown.contents });
  await expect(scan.heading(cannotTell)).toBeVisible();
  const families = scan.page.getByRole("banner").getByRole("link", { name: "Families" });
  await expect(families).toHaveAttribute("target", "_blank");
  await scan.page.goBack();
  await expect(scan.heading(START_TITLE)).toBeFocused();
  await expect(families).not.toHaveAttribute("target", "_blank");
  expect(scan.page.url()).toMatch(/:8931\/$/);
});

test("a file that one antivirus flags is suspicious", async ({ scan }) => {
  await scan.open();
  await scan.choose({ name: "setup.exe", contents: flagged.contents });
  await expect(scan.heading("Suspicious")).toBeVisible();
  await expect(scan.text("detects it as Win.Trojan.Test-1")).toBeVisible();
});

test("published software is not called safe", async ({ scan }) => {
  await scan.open();
  await scan.choose({ name: "tool.exe", contents: published.contents });
  await expect(scan.heading(cannotTell)).toBeVisible();
  await expect(scan.text("CIRCL")).toBeVisible();
  await expect(scan.page.getByRole("heading", { name: /\b(safe|clean)\b/i })).toHaveCount(0);
});

test("a list that answers too late is named and the rest still counts", async ({ scan }) => {
  await scan.open();
  await scan.choose({ name: "setup.exe", contents: slow.contents });
  await expect(scan.text("They didn't answer.")).toBeVisible({ timeout: 9_000 });
  await expect(scan.text("It isn't on CIRCL's public list of known software.")).toBeVisible();
});

test("a second file replaces a scan that is still running", async ({ scan }) => {
  await scan.open();
  await scan.drop({ name: "first.exe", contents: slow.contents });
  await expect(scan.heading("Checking")).toBeFocused();
  await expect(scan.text("first.exe")).toBeVisible();
  await scan.drop({ name: "second.exe", contents: unknown.contents });
  await expect(scan.heading(cannotTell)).toBeVisible();
  await expect(scan.text("second.exe")).toBeVisible();
  await scan.page.waitForTimeout(5_000);
  await expect(scan.text("second.exe")).toBeVisible();
  await expect(scan.page.getByText("first.exe")).toHaveCount(0);
});

test("several files: the first is checked and the rest are mentioned", async ({ scan }) => {
  await scan.open();
  await scan.drop(
    { name: "one.exe", contents: unknown.contents },
    { name: "two.exe", contents: flagged.contents },
    { name: "three.exe", contents: flagged.contents },
  );
  await expect(scan.heading(cannotTell)).toBeVisible();
  await expect(scan.text("one.exe")).toBeVisible();
  await expect(scan.text("skipped 2 more")).toBeVisible();
});

test("an empty file is not looked up", async ({ scan }) => {
  await scan.open();
  await scan.choose({ name: "empty.txt", contents: "" });
  await expect(scan.text("This file is empty")).toBeVisible();
  expect(scan.bodies().map(({ path }) => path)).not.toContain("/api/lookup");
});

test("scans keep working after the connection drops", async ({ scan }) => {
  await scan.open();
  await scan.page.getByLabel("Offline check: send nothing").check();
  await scan.everythingLoaded();
  await scan.page.getByLabel("Offline check: send nothing").uncheck();
  await scan.page.context().setOffline(true);
  for (const name of ["one.txt", "two.txt"]) {
    await scan.drop({ name, contents: unknown.contents });
    await expect(scan.heading(cannotTell)).toBeVisible();
    await expect(scan.text(name)).toBeVisible();
    await expect(scan.text("The lookup didn't answer.")).toBeVisible();
    await expect(scan.text(unknown.sha256)).toBeVisible();
  }
  scan.complaints.length = 0;
});

test("a pasted fingerprint is cleaned up and looked up", async ({ scan }) => {
  await scan.open();
  await scan.lookUp(`  ${unknown.sha256.toUpperCase()} *setup.exe `);
  await expect(scan.heading(cannotTell)).toBeFocused();
  await expect(scan.text("This fingerprint isn't on our lists")).toBeVisible();
  expect(scan.bodies()).toEqual([{ path: "/api/lookup", body: { hash: unknown.sha256 } }]);
  await scan.expectAccessible();
});

test("a wrong fingerprint is explained beside the field", async ({ scan }) => {
  await scan.open();
  const field = scan.page.getByLabel(/paste the file's fingerprint/);
  await scan.lookUp("setup.exe");
  await expect(field).toBeFocused();
  await expect(field).toHaveAccessibleDescription(/That isn't a fingerprint/);
  await scan.page.getByLabel("Offline check: send nothing").check();
  await scan.lookUp(unknown.sha256);
  await expect(field).toHaveAccessibleDescription(/Turn off Offline check first/);
  expect(scan.bodies()).toEqual([]);
});

test("the start page passes accessibility checks at 320 px", async ({ scan }) => {
  await scan.page.setViewportSize({ width: 320, height: 640 });
  await scan.open();
  await scan.expectAccessible();
});
