import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { z } from "zod";
import { RUST_VERSION } from "./engine-files.ts";

const REPOSITORY = fileURLToPath(new URL("..", import.meta.url));
const SUPPLIED = join(REPOSITORY, "tools", "licences");
const PUBLISHED = join(REPOSITORY, "site", "public", "licences", "software.txt");
const RUST_LICENCE = "MIT OR Apache-2.0";
const IN_RUST_STANDARD_LIBRARY = {
  "Rust standard library": RUST_VERSION,
  dlmalloc: "0.2.14",
  foldhash: "0.2.0",
  hashbrown: "0.17.1",
};
const MAX_METADATA = 256 * 1024 * 1024;
const BROWSER_PACKAGES = ["svelte", "hash-wasm", "zod", "@fontsource-variable/archivo"];
const LICENCE_FILE = /^(licen[cs]e|copying|notice|unlicense)/i;

const suppliedTexts: Record<string, string> = {
  "yara-x": "yara-x.txt",
  "yara-x-macros": "yara-x.txt",
  "yara-x-parser": "yara-x.txt",
  "yara-x-proto": "yara-x.txt",
  "alloc-stdlib": "alloc-stdlib.txt",
  ascii_tree: "ascii_tree.txt",
  "asn1-rs-impl": "asn1-rs.txt",
  "fast-tlsh": "fast-tlsh.txt",
  ffuzzy: "ffuzzy.txt",
  "hex-simd": "simd.txt",
  vsimd: "simd.txt",
  "wasm-encoder": "wasm-tools.txt",
  wasmparser: "wasm-tools.txt",
};

const metadataSchema = z.object({
  packages: z.array(
    z.object({
      id: z.string(),
      name: z.string(),
      version: z.string(),
      license: z.string().nullable(),
      source: z.string().nullable(),
      manifest_path: z.string(),
    }),
  ),
  resolve: z.object({
    nodes: z.array(
      z.object({
        id: z.string(),
        deps: z.array(
          z.object({
            pkg: z.string(),
            dep_kinds: z.array(z.object({ kind: z.string().nullable() })),
          }),
        ),
      }),
    ),
  }),
});

type Metadata = z.infer<typeof metadataSchema>;
export type Shipped = { name: string; version: string; licence: string; texts: string[] };

const npmPackage = z.object({ name: z.string(), version: z.string(), license: z.string() });

function readTexts(folder: string): string[] {
  return readdirSync(folder)
    .filter((name) => LICENCE_FILE.test(name))
    .sort()
    .map((name) => readFileSync(join(folder, name), "utf8"));
}

function textsFor(name: string, folder: string): string[] {
  const own = readTexts(folder);
  if (own.length > 0) return own;
  const supplied = suppliedTexts[name];
  if (supplied === undefined) {
    throw new Error(`${name} ships no licence text. Add one to tools/licences.`);
  }
  return [readFileSync(join(SUPPLIED, supplied), "utf8")];
}

export function reachableFrom(root: string, metadata: Metadata): Set<string> {
  const nodes = new Map(metadata.resolve.nodes.map((node) => [node.id, node]));
  const reached = new Set<string>();
  const waiting = [root];
  for (let id = waiting.pop(); id !== undefined; id = waiting.pop()) {
    if (reached.has(id)) continue;
    reached.add(id);
    const needed = nodes.get(id)?.deps.filter((dep) => dep.dep_kinds.some((k) => k.kind === null));
    waiting.push(...(needed ?? []).map((dep) => dep.pkg));
  }
  return reached;
}

function cratesInEngine(): Shipped[] {
  const json = execFileSync(
    "cargo",
    [
      "metadata",
      "--locked",
      "--format-version=1",
      "--filter-platform=wasm32-unknown-unknown",
      `--manifest-path=${join(REPOSITORY, "Cargo.toml")}`,
    ],
    { encoding: "utf8", maxBuffer: MAX_METADATA, stdio: ["ignore", "pipe", "inherit"] },
  );
  const metadata = metadataSchema.parse(JSON.parse(json));
  const engine = metadata.packages.find((entry) => entry.name === "engine");
  if (engine === undefined) throw new Error("The workspace has no engine crate.");
  const reached = reachableFrom(engine.id, metadata);
  return metadata.packages
    .filter((entry) => entry.source !== null && reached.has(entry.id))
    .map((entry) => ({
      name: entry.name,
      version: entry.version,
      licence: entry.license ?? "see text",
      texts: textsFor(entry.name, dirname(entry.manifest_path)),
    }));
}

function standardLibrary(): Shipped[] {
  const texts = [readFileSync(join(SUPPLIED, "rust.txt"), "utf8")];
  return Object.entries(IN_RUST_STANDARD_LIBRARY).map(([name, version]) => ({
    name,
    version,
    licence: RUST_LICENCE,
    texts,
  }));
}

function packagesInBrowser(): Shipped[] {
  return BROWSER_PACKAGES.map((name) => {
    const folder = join(REPOSITORY, "node_modules", name);
    const { version, license } = npmPackage.parse(
      JSON.parse(readFileSync(join(folder, "package.json"), "utf8")),
    );
    return { name, version, licence: license, texts: textsFor(name, folder) };
  });
}

const trimmed = (text: string) =>
  text
    .replace(/\r\n?/g, "\n")
    .replace(/[ \t]+$/gm, "")
    .trim();

export function licenceDocument(shipped: Shipped[]): string {
  const users = new Map<string, string[]>();
  for (const { name, version, licence, texts } of shipped) {
    for (const text of new Set(texts.map(trimmed))) {
      const label = `${name} ${version} (${licence})`;
      users.set(text, [...(users.get(text) ?? []), label]);
    }
  }
  const sections = [...users]
    .map(([text, names]) => ({ text, names: names.toSorted() }))
    .toSorted((a, b) => (a.names.join() < b.names.join() ? -1 : 1))
    .map(
      ({ text, names }) => `${"=".repeat(72)}\n${names.join("\n")}\n${"=".repeat(72)}\n\n${text}`,
    );
  return `Licenses of the software in exochange\n\n${sections.join("\n\n\n")}\n`;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const shipped = [...cratesInEngine(), ...standardLibrary(), ...packagesInBrowser()];
  writeFileSync(PUBLISHED, licenceDocument(shipped));
  console.log(`${shipped.length} packages written to ${PUBLISHED}`);
}
