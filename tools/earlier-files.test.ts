import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, expect, test } from "vitest";
import { keepEarlierFiles } from "./earlier-files.ts";

const SITE = "https://site.test";
let folder: string;

beforeEach(async () => {
  folder = await mkdtemp(join(tmpdir(), "earlier-files-"));
});
afterEach(() => rm(folder, { recursive: true }));

async function build(files: Record<string, string>): Promise<string> {
  const directory = await mkdtemp(join(folder, "build-"));
  await mkdir(join(directory, "_astro"));
  for (const [name, text] of Object.entries(files)) {
    await writeFile(join(directory, "_astro", name), text);
  }
  return directory;
}

const serving = (directory: string) => async (url: string) => {
  const bytes = await readFile(join(directory, url.slice(SITE.length))).catch(() => undefined);
  return bytes ? new Response(new Uint8Array(bytes)) : new Response("missing", { status: 404 });
};
const nothingLive = async () => new Response("missing", { status: 404 });
const filesOf = async (directory: string) => (await readdir(join(directory, "_astro"))).sort();

async function release(files: Record<string, string>, live?: string): Promise<string> {
  const directory = await build(files);
  await keepEarlierFiles(directory, SITE, live ? serving(live) : nothingLive);
  return directory;
}

test("the first release holds only its own files", async () => {
  expect(await filesOf(await release({ "engine.1.wasm": "one" }))).toEqual(["engine.1.wasm"]);
});

test("the files of the two releases before stay, older ones go", async () => {
  let live = await release({ "engine.1.wasm": "one", "font.woff2": "font" });
  for (const number of [2, 3, 4]) {
    live = await release({ [`engine.${number}.wasm`]: `${number}`, "font.woff2": "font" }, live);
  }
  expect(await filesOf(live)).toEqual([
    "engine.2.wasm",
    "engine.3.wasm",
    "engine.4.wasm",
    "font.woff2",
  ]);
});

test("releasing the same build again pushes nothing out", async () => {
  const first = await release({ "engine.1.wasm": "one" });
  const second = await release({ "engine.2.wasm": "two" }, first);
  const again = await release({ "engine.2.wasm": "two" }, second);
  expect(await filesOf(again)).toEqual(["engine.1.wasm", "engine.2.wasm"]);
});

test("a file that changed on the way stops the release", async () => {
  const live = await release({ "engine.1.wasm": "one" });
  await writeFile(join(live, "_astro", "engine.1.wasm"), "something else");
  await expect(release({ "engine.2.wasm": "two" }, live)).rejects.toThrow(
    "isn't the file that was released",
  );
});

test("a site that can't answer stops the release", async () => {
  const directory = await build({ "engine.1.wasm": "one" });
  const busy = async () => new Response("busy", { status: 503 });
  await expect(keepEarlierFiles(directory, SITE, busy)).rejects.toThrow("answered 503");
});

test("a list with a path in a file name is refused", async () => {
  const directory = await build({ "engine.1.wasm": "one" });
  const hostile = async () => Response.json([{ "../../outside.js": "a".repeat(64) }]);
  await expect(keepEarlierFiles(directory, SITE, hostile)).rejects.toThrow();
  expect(await filesOf(directory)).toEqual(["engine.1.wasm"]);
});
