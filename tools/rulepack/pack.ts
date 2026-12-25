import { createHash } from "node:crypto";
import type { Compile, Rejection, RuleText } from "./compiler.ts";
import type { SourceFile } from "./fetch.ts";
import { type FamiliesWithoutRules, type Grades, gradeProblems } from "./grades.ts";
import { isLicenceText, type LicenceId, licenceNamed, licenceOfNotice } from "./licences.ts";
import { parseRules, type Rule } from "./parser.ts";
import { type DroppedRule, keyOf, metaValues, type SourcedRule, selectRules } from "./select.ts";
import { isRuleFile, type Source, type Sources } from "./sources.ts";

export type CatalogEntry = {
  author: string;
  licence: LicenceId;
  url: string;
  description?: string;
  reference?: string;
  grade: "malicious" | "suspicious" | "ungraded";
  family?: string;
};
export type Catalog = { id: string; rules: Record<string, CatalogEntry> };
export type Credit = {
  id: string;
  name: string;
  licence: LicenceId;
  url: string;
  commit: string;
  rules: number;
  authors: string[];
};
export type PackInput = {
  sources: Sources;
  files: Record<string, SourceFile[]>;
  grades: Grades;
  familiesWithoutRules: FamiliesWithoutRules;
  exclusions: Record<string, string>;
  compile: Compile;
};
export type RulePack = {
  pack: Uint8Array;
  catalog: Catalog;
  credits: Credit[];
  licences: Record<string, string>;
  dropped: DroppedRule[];
  rejected: Rejection[];
};

type CreditedRule = SourcedRule & { licence: LicenceId; author: string };

const MAX_AUTHOR_LENGTH = 200;
const MAX_NOTE_LENGTH = 600;
const PACK_ID_LENGTH = 12;

const oneLine = (text: string, maxLength: number) =>
  text
    .replace(/[\p{C}\s]+/gu, " ")
    .trim()
    .slice(0, maxLength);

const stopOn = (problems: string[], title: string) => {
  if (problems.length > 0) throw new Error(`${title}:\n  ${problems.join("\n  ")}`);
};

function licenceOf(rule: Rule, source: Source): LicenceId | undefined {
  const named = metaValues(rule, /^licen[cs]e$/i);
  if (named.length > 0) {
    const ids = new Set(named.map(licenceNamed));
    return ids.size === 1 ? [...ids][0] : undefined;
  }
  return rule.notice === undefined ? source.licence : licenceOfNotice(rule.notice);
}

function authorOf(rule: SourcedRule, source: Source): string | undefined {
  const named = [
    [...new Set(metaValues(rule, /^author$/i))].join(", "),
    metaValues(rule, /^copyright$/i).join(", "),
    source.authorsByFile?.[rule.path] ?? "",
    source.defaultAuthor ?? "",
  ];
  return named.map((name) => oneLine(name, MAX_AUTHOR_LENGTH)).find((name) => name !== "");
}

function licenceTextOf(id: string, source: Source, files: SourceFile[]): string {
  const file = files.find(({ path }) => path === source.licenceFile);
  if (file === undefined) throw new Error(`${id} has no file ${source.licenceFile}`);
  if (!isLicenceText(source.licence, file.text)) {
    throw new Error(`${id}: ${source.licenceFile} isn't the text of ${source.licence}`);
  }
  return file.text;
}

function rulesOf(id: string, source: Source, files: SourceFile[]): SourcedRule[] {
  return files
    .filter(({ path }) => isRuleFile(source, path))
    .flatMap(({ path, text }) => {
      const { includes, rules } = parseRules(text);
      if (includes.length > 0) throw new Error(`${id}: ${path} includes other files`);
      return rules.map((rule) => ({
        ...rule,
        source: id,
        path,
        licence: licenceOf(rule, source),
      }));
    });
}

function credited(rules: SourcedRule[], sources: Sources): CreditedRule[] {
  const problems: string[] = [];
  const complete = rules.flatMap((rule): CreditedRule[] => {
    const source = sources[rule.source];
    const author = source && authorOf(rule, source);
    const { licence } = rule;
    if (author !== undefined && licence !== undefined) return [{ ...rule, author, licence }];
    const missing = author === undefined ? "author" : "licence";
    problems.push(`${keyOf(rule)} in ${rule.path} has no ${missing}`);
    return [];
  });
  stopOn(problems, "Every rule needs an author and a licence");
  return complete;
}

const compiledPath = ({ source, path }: SourcedRule) => `${source}/${path}`;

function textsToCompile(rules: SourcedRule[]): RuleText[] {
  const files = Map.groupBy(rules, compiledPath);
  return [...files.values()].flatMap((rulesOfFile) => {
    const [first] = rulesOfFile;
    if (first === undefined) return [];
    const modules = [...new Set(rulesOfFile.flatMap((rule) => rule.modules))].toSorted();
    const imports = modules.map((name) => `import "${name}"`);
    return [
      {
        namespace: first.source,
        path: compiledPath(first),
        text: [...imports, ...rulesOfFile.map(({ text }) => text), ""].join("\n"),
      },
    ];
  });
}

const encodedPath = (path: string) => path.split("/").map(encodeURIComponent).join("/");
const webAddress = (text: string) => /^https?:\/\/\S+$/.exec(text)?.[0];

function catalogEntry(rule: CreditedRule, { repository, commit }: Source, grades: Grades) {
  const description = oneLine(metaValues(rule, /^description$/i)[0] ?? "", MAX_NOTE_LENGTH);
  const reference = webAddress(oneLine(metaValues(rule, /^reference$/i)[0] ?? "", MAX_NOTE_LENGTH));
  return {
    author: rule.author,
    licence: rule.licence,
    url: `${repository}/blob/${commit}/${encodedPath(rule.path)}#L${rule.line}`,
    ...(description && { description }),
    ...(reference && { reference }),
    ...(grades[keyOf(rule)] ?? { grade: "ungraded" as const }),
  };
}

function licenceFile(text: string, id: string, source: Source, rules: CreditedRule[]): string {
  const own = rules.filter((rule) => rule.source === id);
  const underOther = Map.groupBy(
    own.filter(({ licence }) => licence !== source.licence),
    ({ licence }) => licence,
  );
  const exceptions = [...underOther].map(([licence, exceptional]) =>
    [
      `These rules of ${source.name} are under ${licence}:`,
      ...exceptional.map(({ name, author }) => `- ${name}, by ${author}`),
    ].join("\n"),
  );
  const notices = new Set(own.flatMap(({ notice }) => notice ?? []));
  const separator = `\n\n${"-".repeat(72)}\n\n`;
  return `${[text.trim(), ...exceptions, ...notices].join(separator)}\n`;
}

const creditFor = (id: string, source: Source, rules: CreditedRule[]): Credit => {
  const own = rules.filter((rule) => rule.source === id);
  return {
    id,
    name: source.name,
    licence: source.licence,
    url: source.repository,
    commit: source.commit,
    rules: own.length,
    authors: [...new Set(own.map(({ author }) => author))].toSorted(),
  };
};

export function buildPack(input: PackInput): RulePack {
  const { sources, files, grades, familiesWithoutRules, exclusions, compile } = input;
  const licenceTexts: Record<string, string> = {};
  const rules: SourcedRule[] = [];
  for (const [id, source] of Object.entries(sources)) {
    const ownFiles = files[id] ?? [];
    licenceTexts[id] = licenceTextOf(id, source, ownFiles);
    rules.push(...rulesOf(id, source, ownFiles));
  }

  const known = new Set(rules.map(keyOf));
  stopOn(
    Object.keys(exclusions).filter((key) => !known.has(key)),
    "rules/excluded.json names rules that don't exist",
  );
  const { kept, dropped } = selectRules(rules, new Set(Object.keys(exclusions)));
  const candidates = credited(kept, sources);
  const beforeCompiling = new Set(candidates.map(keyOf));
  stopOn(gradeProblems(grades, familiesWithoutRules, beforeCompiling), "The grades don't fit");

  const { pack, rejected } = compile(textsToCompile(candidates));
  const refused = new Set(rejected.map(({ path, rule }) => `${path}:${rule}`));
  const packed = candidates.filter((rule) => !refused.has(`${compiledPath(rule)}:${rule.name}`));
  stopOn(
    gradeProblems(grades, familiesWithoutRules, new Set(packed.map(keyOf))),
    "The compiler rejected graded rules",
  );

  const entries = packed.flatMap((rule): [string, CatalogEntry][] => {
    const source = sources[rule.source];
    return source ? [[keyOf(rule), catalogEntry(rule, source, grades)]] : [];
  });
  return {
    pack,
    catalog: {
      id: createHash("sha256").update(pack).digest("hex").slice(0, PACK_ID_LENGTH),
      rules: Object.fromEntries(entries),
    },
    credits: Object.entries(sources).map(([id, source]) => creditFor(id, source, packed)),
    licences: Object.fromEntries(
      Object.entries(sources).map(([id, source]) => [
        id,
        licenceFile(licenceTexts[id] ?? "", id, source, packed),
      ]),
    ),
    dropped,
    rejected,
  };
}
