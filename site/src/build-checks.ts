import { createHash } from "node:crypto";
import { readdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import type { AstroIntegration } from "astro";
import { engineManifest } from "./scanner/engine-manifest.ts";

const ENGINE_FOLDER = fileURLToPath(new URL("engine/generated", import.meta.url));
const SPEAKS_OF_LAUNCH = /\b(?:at|before)\s+launch\b|\bbefore\s+the\s+site\s+opens\b/i;

async function matches(path: string, { sha256, size }: { sha256: string; size: number }) {
  const bytes = await readFile(path).catch(() => undefined);
  if (bytes?.length !== size) return false;
  return createHash("sha256").update(bytes).digest("hex") === sha256;
}

export async function engineProblem(folder: string): Promise<string | undefined> {
  const manifest = await readFile(join(folder, "manifest.json"), "utf8")
    .then((text) => engineManifest.parse(JSON.parse(text)))
    .catch(() => undefined);
  if (!manifest) return "manifest.json is missing or can't be read";
  for (const [name, listed] of Object.entries(manifest.files)) {
    if (!(await matches(join(folder, name), listed))) return `${name} doesn't match manifest.json`;
  }
  return undefined;
}

export async function unfinishedPages(folder: string): Promise<string[]> {
  const files = await readdir(folder, { recursive: true });
  const pages = files.filter((file) => file.endsWith(".html"));
  const texts = await Promise.all(pages.map((page) => readFile(join(folder, page), "utf8")));
  return pages.filter((_page, index) => SPEAKS_OF_LAUNCH.test(texts[index] ?? ""));
}

export const buildChecks = (): AstroIntegration => ({
  name: "exochange-build-checks",
  hooks: {
    "astro:build:start": async () => {
      const { EXOCHANGE_RELEASE, EXOCHANGE_WITHOUT_ENGINE } = process.env;
      if (EXOCHANGE_WITHOUT_ENGINE && !EXOCHANGE_RELEASE) return;
      const problem = await engineProblem(ENGINE_FOLDER);
      if (!problem) return;
      throw new Error(
        `The scanner engine can't be used: ${problem}. Run "pnpm engine", or set EXOCHANGE_WITHOUT_ENGINE=1 to build the site without it.`,
      );
    },
    "astro:build:done": async ({ dir }) => {
      if (!process.env.EXOCHANGE_RELEASE) return;
      const pages = await unfinishedPages(fileURLToPath(dir));
      if (pages.length === 0) return;
      throw new Error(`These pages still speak of the time before launch: ${pages.join(", ")}`);
    },
  },
});
