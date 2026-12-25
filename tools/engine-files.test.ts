import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, expect, test } from "vitest";
import { hasEngine, writeManifest } from "./engine-files.ts";

let directory: string;
beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), "engine-files-test-"));
});
afterEach(() => rmSync(directory, { recursive: true, force: true }));

const write = (files: Record<string, string>) => {
  for (const [name, text] of Object.entries(files)) writeFileSync(join(directory, name), text);
};

const engineThatAccepts = (pack: string) => `
  export const initSync = () => {};
  export const engineVersion = () => "1.2.3";
  export class Engine {
    constructor(pack, catalog) {
      if (new TextDecoder().decode(pack) !== ${JSON.stringify(pack)}) throw new Error("wrong pack");
    }
    free() {}
  }`;

test("an engine is there only with its program", () => {
  write({ "engine.js": "" });
  expect(hasEngine(directory)).toBe(false);
  write({ "engine_bg.wasm": "" });
  expect(hasEngine(directory)).toBe(true);
});

test("the manifest names the engine and every file it was checked with", async () => {
  write({
    "engine.js": engineThatAccepts("rules"),
    "engine_bg.wasm": "abc",
    "rules.bin": "rules",
    "catalog.json": "{}",
  });
  const manifest = await writeManifest(directory);
  expect(manifest.engine).toBe("1.2.3");
  expect(Object.keys(manifest.files)).toEqual(["engine_bg.wasm", "rules.bin", "catalog.json"]);
  expect(manifest.files["engine_bg.wasm"]).toEqual({
    sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    size: 3,
  });
  expect(JSON.parse(readFileSync(join(directory, "manifest.json"), "utf8"))).toEqual(manifest);
});

test("a pack the engine can't load leaves no manifest", async () => {
  write({
    "engine.js": engineThatAccepts("rules"),
    "engine_bg.wasm": "abc",
    "rules.bin": "older rules",
    "catalog.json": "{}",
  });
  await expect(writeManifest(directory)).rejects.toThrow("can't use the rule pack");
  expect(() => readFileSync(join(directory, "manifest.json"))).toThrow();
});
