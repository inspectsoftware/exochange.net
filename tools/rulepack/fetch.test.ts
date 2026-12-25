import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gunzipSync, gzipSync } from "node:zlib";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { digestOf, sourceFiles } from "./fetch.ts";
import { source } from "./samples.ts";

const repository = [
  { path: "yara/b.yar", bytes: Buffer.from("rule b { condition: true }") },
  { path: "yara/skipped.yar", bytes: Buffer.from("rule skipped { condition: true }") },
  { path: "README.md", bytes: Buffer.from("read me") },
  { path: "LICENSE", bytes: Buffer.from("terms") },
  { path: "yara/a.yar", bytes: Buffer.from("rule a { condition: true }") },
];
const selected = repository.filter(({ path }) => /^(LICENSE|yara\/[ab]\.yar)$/.test(path));
const pinned = { ...source, digest: digestOf(selected) };

let cache: string;
beforeEach(() => {
  cache = mkdtempSync(join(tmpdir(), "rulepack-test-"));
});
afterEach(() => rmSync(cache, { recursive: true, force: true }));

const readFiles = () =>
  vi.fn((_repository: string, _commit: string, wanted: (path: string) => boolean) =>
    repository.filter(({ path }) => wanted(path)),
  );

describe("sourceFiles", () => {
  test("fetches the licence and the selected files in a fixed order", () => {
    const files = sourceFiles("example", pinned, cache, readFiles());
    expect(files.map(({ path }) => path)).toEqual(["LICENSE", "yara/a.yar", "yara/b.yar"]);
    expect(files[1]?.text).toBe("rule a { condition: true }");
  });

  test("asks for the pinned commit once and then uses the cache", () => {
    const read = readFiles();
    const first = sourceFiles("example", pinned, cache, read);
    expect(sourceFiles("example", pinned, cache, read)).toEqual(first);
    expect(read).toHaveBeenCalledOnce();
    expect(read.mock.calls[0]?.slice(0, 2)).toEqual([pinned.repository, pinned.commit]);
  });

  test("fetches again when the commit changes", () => {
    const read = readFiles();
    sourceFiles("example", pinned, cache, read);
    sourceFiles("example", { ...pinned, commit: "b".repeat(40) }, cache, read);
    expect(read).toHaveBeenCalledTimes(2);
  });

  test("refuses files that don't have the pinned digest and doesn't cache them", () => {
    const wrong = { ...pinned, digest: "0".repeat(64) };
    expect(() => sourceFiles("example", wrong, cache, readFiles())).toThrow(pinned.digest);
    expect(readdirSync(cache)).toEqual([]);
  });

  test("refuses a cache that was changed", () => {
    sourceFiles("example", pinned, cache, readFiles());
    const file = join(cache, "example.json.gz");
    const changed = JSON.parse(gunzipSync(readFileSync(file)).toString());
    changed.files[1].base64 = Buffer.from("rule changed { condition: true }").toString("base64");
    writeFileSync(file, gzipSync(JSON.stringify(changed)));
    expect(() => sourceFiles("example", pinned, cache, readFiles())).toThrow(/digest/);
  });
});

describe("digestOf", () => {
  test("depends on names and contents, not on order", () => {
    const digest = digestOf(selected);
    expect(digestOf(selected.toReversed())).toBe(digest);
    const renamed = selected.map((file, index) => (index ? file : { ...file, path: "x" }));
    expect(digestOf(renamed)).not.toBe(digest);
  });
});
