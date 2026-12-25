import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { buildEngine } from "../build-engine.ts";
import {
  CATALOG,
  GENERATED,
  hasEngine,
  MANIFEST,
  PACK,
  printManifest,
  REPOSITORY,
  writeManifest,
} from "../engine-files.ts";
import { type Compile, loadEngineCompiler } from "./compiler.ts";
import { sourceFiles } from "./fetch.ts";
import { parseExclusions, parseFamiliesWithoutRules, parseGrades } from "./grades.ts";
import { buildPack, type RulePack } from "./pack.ts";
import { dropReasons, keyOf } from "./select.ts";
import { parseSources, type Sources } from "./sources.ts";

const CACHE = join(REPOSITORY, "rules", "cache");
const SUMMARY = join(CACHE, "summary.json");
const LICENCES = join(REPOSITORY, "site", "public", "licences");

const read = (name: string) => readFileSync(join(REPOSITORY, "rules", name), "utf8");
const asJson = (value: unknown) => `${JSON.stringify(value, null, 2)}\n`;

const countBy = <T>(items: T[], key: (item: T) => string): Record<string, number> =>
  Object.fromEntries([...Map.groupBy(items, key)].map(([name, group]) => [name, group.length]));

function summaryOf({ catalog, credits, dropped, rejected }: RulePack) {
  const entries = Object.values(catalog.rules);
  return {
    id: catalog.id,
    found: entries.length + dropped.length + rejected.length,
    inPack: entries.length,
    bySource: Object.fromEntries(credits.map(({ id, rules }) => [id, rules])),
    byGrade: countBy(entries, ({ grade }) => grade),
    byFamily: countBy(
      entries.filter(({ family }) => family !== undefined),
      ({ family, grade }) => `${family}, ${grade}`,
    ),
    droppedByReason: countBy(dropped, ({ reason }) => reason),
    reasons: dropReasons,
    dropped: dropped.map(({ rule, reason }) => ({ rule: keyOf(rule), path: rule.path, reason })),
    rejected,
  };
}

function writeOutputs(built: RulePack) {
  for (const directory of [CACHE, GENERATED, LICENCES]) mkdirSync(directory, { recursive: true });
  writeFileSync(join(GENERATED, PACK), built.pack);
  writeFileSync(join(GENERATED, CATALOG), `${JSON.stringify(built.catalog)}\n`);
  writeFileSync(join(GENERATED, "credits.json"), asJson(built.credits));
  for (const [id, text] of Object.entries(built.licences)) {
    writeFileSync(join(LICENCES, `${id}.txt`), text);
  }
  writeFileSync(SUMMARY, asJson(summaryOf(built)));
}

function report(built: RulePack, compileMilliseconds: number) {
  const { dropped, reasons, ...totals } = summaryOf(built);
  console.log(asJson(totals).trim());
  console.log(`compiled in ${(compileMilliseconds / 1000).toFixed(1)} s`);
  console.log(`${dropped.length} rules dropped, each listed in ${SUMMARY}`);
}

const fetchAll = (sources: Sources) =>
  Object.fromEntries(
    Object.entries(sources).map(([id, source]) => [id, sourceFiles(id, source, CACHE)]),
  );

if (!hasEngine(GENERATED)) buildEngine(GENERATED);
rmSync(join(GENERATED, MANIFEST), { force: true });
const compiler = await loadEngineCompiler(GENERATED);
let compileMilliseconds = 0;
const timedCompile: Compile = (files) => {
  const start = performance.now();
  const compiled = compiler(files);
  compileMilliseconds = performance.now() - start;
  return compiled;
};

const sources = parseSources(read("sources.json"));
const built = buildPack({
  sources,
  files: fetchAll(sources),
  grades: parseGrades(read("grades.json")),
  familiesWithoutRules: parseFamiliesWithoutRules(read("families.json")),
  exclusions: parseExclusions(read("excluded.json")),
  compile: timedCompile,
});
writeOutputs(built);
report(built, compileMilliseconds);
printManifest(GENERATED, await writeManifest(GENERATED));
