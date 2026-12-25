import { expect, test } from "vitest";
import { compareWithRelease } from "./compare-release.ts";

const SITE = "https://site.test";
const hashOf = (digit: string) => digit.repeat(64);
const listed = (digit: string) => ({ sha256: hashOf(digit), size: 1 });
const manifest = {
  engine: "1",
  files: { "engine_bg.wasm": listed("a"), "rules.bin": listed("b"), "catalog.json": listed("c") },
};
const live = (...releases: Record<string, string>[]) => {
  return async (url: string) =>
    url === `${SITE}/releases.json` ? Response.json(releases) : new Response("", { status: 404 });
};
const verdicts = async (fetcher: (url: string) => Promise<Response>) =>
  (await compareWithRelease(manifest, SITE, fetcher)).map(({ live }) => live);

test("a build with the live files is the same", async () => {
  const release = {
    "engine_bg.1.wasm": hashOf("a"),
    "rules.1.bin": hashOf("b"),
    "catalog.1.json": hashOf("c"),
    "index.1.js": hashOf("d"),
  };
  expect(await verdicts(live(release))).toEqual([true, true, true]);
});

test("a changed file is named, also when an earlier release still holds it", async () => {
  const newest = { "engine_bg.2.wasm": hashOf("e"), "rules.1.bin": hashOf("b") };
  const earlier = { "engine_bg.1.wasm": hashOf("a"), "catalog.1.json": hashOf("c") };
  expect(await verdicts(live(newest, earlier))).toEqual([false, true, false]);
});

test("a site without a release list matches nothing", async () => {
  const nothing = async () => new Response("", { status: 404 });
  expect(await verdicts(nothing)).toEqual([false, false, false]);
});
