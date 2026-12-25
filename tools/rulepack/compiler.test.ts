import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, expect, test } from "vitest";
import { loadEngineCompiler } from "./compiler.ts";

let directory: string;
beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), "rulepack-test-"));
  writeFileSync(join(directory, "engine_bg.wasm"), "engine");
});
afterEach(() => rmSync(directory, { recursive: true, force: true }));

const writeEngine = (rejected: object[]) =>
  writeFileSync(
    join(directory, "engine.js"),
    `let started = "";
    export const initSync = ({ module }) => { started = module.toString(); };
    export const compileRules = (filesJson) => ({
      pack: () => new TextEncoder().encode(started + filesJson),
      rejected: () => ${JSON.stringify(JSON.stringify(rejected))},
    });`,
  );

const files = [{ namespace: "example", path: "example/a.yar", text: "rule a { condition: true }" }];

test("starts the engine and hands it the rules as JSON", async () => {
  const rejected = [{ path: "example/a.yar", rule: "a", error: "bad rule" }];
  writeEngine(rejected);
  const compiled = (await loadEngineCompiler(directory))(files);
  expect(Buffer.from(compiled.pack).toString()).toBe(`engine${JSON.stringify(files)}`);
  expect(compiled.rejected).toEqual(rejected);
});

test("stops when the engine can't say which rule it rejected", async () => {
  writeEngine([{ path: "example/a.yar", error: "bad rule" }]);
  const compile = await loadEngineCompiler(directory);
  expect(() => compile(files)).toThrow();
});
