import { createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { gzipSync } from "node:zlib";

export type ManifestFile = { sha256: string; size: number };
export type Manifest = { engine: string; files: Record<string, ManifestFile> };

type CompiledRules = { pack(): Uint8Array; rejected(): string };
export type EngineModule = {
  initSync(options: { module: Uint8Array }): unknown;
  engineVersion(): string;
  compileRules(filesJson: string): CompiledRules;
  Engine: new (
    pack: Uint8Array,
    catalog: Uint8Array,
  ) => {
    analyze(name: string, bytes: Uint8Array, hashes: string, onStage: () => void): string;
    free(): void;
  };
};

export const RUST_VERSION = "1.100.0";
export const REPOSITORY = fileURLToPath(new URL("..", import.meta.url));
export const GENERATED = join(REPOSITORY, "site", "src", "engine", "generated");
export const MODULE = "engine.js";
export const PROGRAM = "engine_bg.wasm";
export const PACK = "rules.bin";
export const CATALOG = "catalog.json";
export const MANIFEST = "manifest.json";

export const hasEngine = (directory: string) =>
  [MODULE, PROGRAM].every((name) => existsSync(join(directory, name)));

export async function loadEngine(directory: string): Promise<EngineModule> {
  const engine: EngineModule = await import(pathToFileURL(join(directory, MODULE)).href);
  engine.initSync({ module: readFileSync(join(directory, PROGRAM)) });
  return engine;
}

const describe = (bytes: Uint8Array): ManifestFile => ({
  sha256: createHash("sha256").update(bytes).digest("hex"),
  size: bytes.byteLength,
});

export async function writeManifest(directory: string): Promise<Manifest> {
  const read = (name: string) => readFileSync(join(directory, name));
  const engine = await loadEngine(directory);
  try {
    new engine.Engine(read(PACK), read(CATALOG)).free();
  } catch (error) {
    throw new Error(`The engine can't use the rule pack in ${directory}`, { cause: error });
  }
  const manifest: Manifest = {
    engine: engine.engineVersion(),
    files: Object.fromEntries([PROGRAM, PACK, CATALOG].map((name) => [name, describe(read(name))])),
  };
  writeFileSync(join(directory, MANIFEST), `${JSON.stringify(manifest, null, 2)}\n`);
  return manifest;
}

export function printManifest(directory: string, { engine, files }: Manifest) {
  console.log(`engine ${engine} in ${directory}`);
  for (const [name, { size, sha256 }] of Object.entries(files)) {
    const compressed = gzipSync(readFileSync(join(directory, name))).byteLength;
    console.log(`${name}: ${size} bytes, ${compressed} gzipped, sha256 ${sha256}`);
  }
}
