import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseArgs } from "node:util";
import { CATALOG, GENERATED, loadEngine, PACK } from "./engine-files.ts";
import { exoscan } from "./exoscan.ts";

const fromEngine = (name: string) => readFileSync(join(GENERATED, name));

const hashesOf = (bytes: Uint8Array) =>
  JSON.stringify(
    Object.fromEntries(
      ["md5", "sha1", "sha256"].map((kind) => [kind, createHash(kind).update(bytes).digest("hex")]),
    ),
  );

async function compareOver(folders: string[], limit: string) {
  const { Engine } = await loadEngine(GENERATED);
  const engine = new Engine(fromEngine(PACK), fromEngine(CATALOG));
  const scratch = mkdtempSync(join(tmpdir(), "exochange-compare-"));
  const reports = join(scratch, "reports.jsonl");
  try {
    const paths: string[] = [];
    const options = ["--jsonl", "--reports", reports, "--limit", limit];
    for await (const line of exoscan(options, folders)) paths.push(JSON.parse(line).path);
    const native = readFileSync(reports, "utf8").trimEnd().split("\n");
    return paths.map((path, index) => {
      const report = native[index] ?? "";
      const bytes = readFileSync(path);
      const { name } = JSON.parse(report).file;
      return { path, same: engine.analyze(name, bytes, hashesOf(bytes), () => {}) === report };
    });
  } finally {
    rmSync(scratch, { recursive: true });
  }
}

const { values, positionals } = parseArgs({
  options: { limit: { type: "string", default: "300" } },
  allowPositionals: true,
});
if (positionals.length === 0) throw new Error("Name at least one folder with files to compare");

const compared = await compareOver(positionals, values.limit);
const different = compared.filter(({ same }) => !same);
for (const { path } of different) console.log(`different: ${path}`);
console.log(`${compared.length - different.length} of ${compared.length} reports are the same`);
if (different.length > 0 || compared.length === 0) process.exitCode = 1;
