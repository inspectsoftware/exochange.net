import { appendFile, readFile } from "node:fs/promises";
import { join } from "node:path";
import { engineManifest } from "../site/src/scanner/engine-manifest.ts";
import { type Fetcher, liveReleases } from "./earlier-files.ts";
import { GENERATED, MANIFEST } from "./engine-files.ts";

type Comparison = { name: string; sha256: string; live: boolean };

export async function compareWithRelease(
  manifest: unknown,
  site: string,
  fetcher: Fetcher = fetch,
): Promise<Comparison[]> {
  const { files } = engineManifest.parse(manifest);
  const [newest = {}] = await liveReleases(site, fetcher);
  const live = new Set(Object.values(newest));
  return Object.entries(files).map(([name, { sha256 }]) => ({
    name,
    sha256,
    live: live.has(sha256),
  }));
}

if (import.meta.main) {
  const [site] = process.argv.slice(2);
  if (!site) throw new Error("Name the live site, such as https://exochange.net");
  const manifest = JSON.parse(await readFile(join(GENERATED, MANIFEST), "utf8"));
  const compared = await compareWithRelease(manifest, new URL(site).origin);
  const lines = compared.map(
    ({ name, sha256, live }) => `${live ? "same" : "different"}: ${name} ${sha256}`,
  );
  console.log(lines.join("\n"));
  const summary = process.env.GITHUB_STEP_SUMMARY;
  if (summary) await appendFile(summary, `${lines.map((line) => `- ${line}`).join("\n")}\n`);
  if (compared.some(({ live }) => !live)) process.exitCode = 1;
}
