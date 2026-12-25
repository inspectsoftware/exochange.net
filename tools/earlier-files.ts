import { createHash } from "node:crypto";
import { mkdir, readdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import * as z from "zod/mini";
import { REPOSITORY } from "./engine-files.ts";

const EARLIER_RELEASES = 2;
const FILES = "_astro";
const LIST = "releases.json";

const fileName = z.string().check(z.regex(/^[\w-][\w.-]*$/));
const sha256 = z.string().check(z.regex(/^[0-9a-f]{64}$/));
const releases = z.array(z.record(fileName, sha256));

type Release = z.infer<typeof releases>[number];
export type Fetcher = (url: string) => Promise<Response>;

const digest = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");

async function filesIn(folder: string): Promise<Release> {
  const names = (await readdir(folder)).sort();
  const digests = await Promise.all(
    names.map(async (name) => digest(await readFile(join(folder, name)))),
  );
  return Object.fromEntries(names.map((name, index) => [name, digests[index] ?? ""]));
}

export async function liveReleases(site: string, fetcher: Fetcher = fetch): Promise<Release[]> {
  const response = await fetcher(`${site}/${LIST}`);
  if (response.status === 404) return [];
  if (!response.ok) throw new Error(`${site}/${LIST} answered ${response.status}`);
  return releases.parse(await response.json());
}

async function download(url: string, expected: string, fetcher: Fetcher): Promise<Uint8Array> {
  const response = await fetcher(url);
  if (!response.ok) throw new Error(`${url} answered ${response.status}`);
  const bytes = new Uint8Array(await response.arrayBuffer());
  if (digest(bytes) !== expected) throw new Error(`${url} isn't the file that was released`);
  return bytes;
}

const sameFiles = (one: Release, other: Release) =>
  Object.keys(one).length === Object.keys(other).length &&
  Object.entries(one).every(([name, hash]) => other[name] === hash);

export async function keepEarlierFiles(
  build: string,
  site: string,
  fetcher: Fetcher = fetch,
): Promise<string[]> {
  const folder = join(build, FILES);
  await mkdir(folder, { recursive: true });
  const current = await filesIn(folder);
  const earlier = (await liveReleases(site, fetcher))
    .filter((release) => !sameFiles(release, current))
    .slice(0, EARLIER_RELEASES);
  const missing = Object.entries(Object.assign({}, ...earlier) as Release).filter(
    ([name]) => !(name in current),
  );
  for (const [name, hash] of missing) {
    const bytes = await download(`${site}/${FILES}/${name}`, hash, fetcher);
    await writeFile(join(folder, name), bytes);
  }
  await writeFile(join(build, LIST), `${JSON.stringify([current, ...earlier], null, 2)}\n`);
  return missing.map(([name]) => name);
}

if (import.meta.main) {
  const [site] = process.argv.slice(2);
  if (!site) throw new Error("Name the live site, such as https://exochange.net");
  const kept = await keepEarlierFiles(join(REPOSITORY, "site", "dist"), new URL(site).origin);
  console.log(`Kept ${kept.length} files of earlier releases`);
}
