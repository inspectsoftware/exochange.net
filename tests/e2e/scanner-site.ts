import { createHash } from "node:crypto";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { build } from "astro";
import { serveFolder } from "./static-site.ts";

const EMPTY_PROGRAM = Uint8Array.of(0, 0x61, 0x73, 0x6d, 1, 0, 0, 0);
const seams = ["engine-files.ts", "engine-module.ts"];

const [port = "0"] = process.argv.slice(2);
const home = join(tmpdir(), `exochange-scanner-${port}`);

const slashes = (path: string) => path.replaceAll("\\", "/");

function writeFakeEngine(folder: string) {
  mkdirSync(folder, { recursive: true });
  const parts = {
    "engine_bg.wasm": EMPTY_PROGRAM,
    "rules.bin": Buffer.from("fake rules"),
    "catalog.json": Buffer.from("{}"),
  };
  const files = Object.fromEntries(
    Object.entries(parts).map(([name, bytes]) => {
      writeFileSync(join(folder, name), bytes);
      const sha256 = createHash("sha256").update(bytes).digest("hex");
      return [name, { sha256, size: bytes.length }];
    }),
  );
  writeFileSync(join(folder, "manifest.json"), JSON.stringify({ engine: "test", files }));
  const analyser = slashes(join(import.meta.dirname, "fake-engine.ts"));
  writeFileSync(
    join(folder, "engine.js"),
    `export { default, Engine } from ${JSON.stringify(analyser)};\n`,
  );
}

const useEngineFrom = (folder: string) => ({
  name: "test-engine",
  enforce: "pre" as const,
  transform(code: string, id: string) {
    const file = slashes(id);
    if (!seams.some((seam) => file.endsWith(`/scanner/${seam}`))) return undefined;
    return code.replaceAll("../engine/generated", slashes(relative(dirname(file), folder)));
  },
});

const engine = join(home, "engine");
const outDir = join(home, "dist");
rmSync(home, { recursive: true, force: true });
writeFakeEngine(engine);
process.env.EXOCHANGE_WITHOUT_ENGINE = "1";
await build({
  root: "site",
  outDir,
  cacheDir: join(home, "cache"),
  logLevel: "warn",
  vite: {
    plugins: [useEngineFrom(engine)],
    worker: { plugins: () => [useEngineFrom(engine)] },
  },
});
const site = await serveFolder(outDir, Number(port));
console.log(site.origin);
