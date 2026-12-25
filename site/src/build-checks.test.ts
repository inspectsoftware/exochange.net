import { createHash } from "node:crypto";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, test } from "vitest";
import { engineProblem, unfinishedPages } from "./build-checks.ts";

const newFolder = () => mkdtemp(join(tmpdir(), "exochange-checks-"));

async function builtEngine() {
  const folder = await newFolder();
  const files: Record<string, { sha256: string; size: number }> = {};
  for (const name of ["engine_bg.wasm", "rules.bin", "catalog.json"]) {
    const sha256 = createHash("sha256").update(name).digest("hex");
    files[name] = { sha256, size: name.length };
    await writeFile(join(folder, name), name);
  }
  await writeFile(join(folder, "engine.js"), "");
  await writeFile(join(folder, "manifest.json"), JSON.stringify({ files }));
  return folder;
}

test("an engine that matches its manifest has no problem", async () => {
  expect(await engineProblem(await builtEngine())).toBeUndefined();
});

test("a missing engine is a problem", async () => {
  expect(await engineProblem(await newFolder())).toBe("manifest.json is missing or can't be read");
});

test.each(["{", "{}"])("a manifest that holds %s is a problem", async (text) => {
  const folder = await builtEngine();
  await writeFile(join(folder, "manifest.json"), text);
  expect(await engineProblem(folder)).toBe("manifest.json is missing or can't be read");
});

test("rules from another build are a problem", async () => {
  const folder = await builtEngine();
  await writeFile(join(folder, "rules.bin"), "rules.old");
  expect(await engineProblem(folder)).toBe("rules.bin doesn't match manifest.json");
});

test("pages that still speak of the time before launch are named", async () => {
  const folder = await newFolder();
  await writeFile(join(folder, "ready.html"), "<p>Write to us.</p>");
  await writeFile(join(folder, "open.html"), "<p>We will add it\n before the site opens.</p>");
  await writeFile(join(folder, "early.html"), "<p>We want this off before launch.</p>");
  expect((await unfinishedPages(folder)).toSorted()).toEqual(["early.html", "open.html"]);
});
