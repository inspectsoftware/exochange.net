import { hashKindOf } from "../../../shared/contract.ts";
import type { LookupOutcome } from "../scanner/api.ts";
import { sortAntivirusNames } from "./antivirus-names.ts";
import {
  type Detection,
  type Finding,
  type NamedRule,
  type Note,
  namedRule,
  type ProofItem,
} from "./findings.ts";
import { counted, groupBy, shown, unique } from "./words.ts";

type Grade = { grade: "malicious" | "suspicious"; family?: string | undefined };
type RuleKey = `${string}/${string}`;
export type GradedRules = Readonly<Record<RuleKey, Grade>>;

type LookupReading = { findings: Finding[]; notes: Note[] };

type Answers = Exclude<LookupOutcome, string>;
type Listed<Answer> = Extract<Answer, { status: "listed" }>;

const LISTS_NOT_CHECKED = "We didn't check the known-malware lists.";
const NAME_LENGTH = 60;
const NO_OPINION_TRUST = 50;
const FALSE_ALARMS = "Such lists raise more false alarms";

const silence: Record<Extract<LookupOutcome, string>, string> = {
  skipped: "Offline check is on.",
  busy: "The lookup is busy, so try again in a minute.",
  unavailable: "The lookup didn't answer.",
};

function maliciousRulesByName(graded: GradedRules): Map<string, NamedRule> {
  const byName = groupBy(Object.entries(graded), ([key]) => key.slice(key.indexOf("/") + 1));
  return new Map(
    [...byName].flatMap(([name, entries]) => {
      const grades = entries.map(([, grade]) => grade);
      if (grades.some(({ grade }) => grade !== "malicious")) return [];
      const [family, ...others] = unique(grades.map((grade) => grade.family));
      return [[name, namedRule(name, others.length === 0 ? family : undefined)] as const];
    }),
  );
}

const yaraifyFact = (hash: string, fact: string): ProofItem => ({
  from: "lookup",
  source: "YARAify",
  link:
    hashKindOf(hash) === "sha256"
      ? `https://yaraify.abuse.ch/sample/${encodeURIComponent(hash)}/`
      : "https://yaraify.abuse.ch/",
  fact,
});

const circlFact = (hash: string, fact: string): ProofItem => ({
  from: "lookup",
  source: "CIRCL hashlookup",
  link: `https://hashlookup.circl.lu/lookup/${hashKindOf(hash) ?? "sha256"}/${encodeURIComponent(hash)}`,
  fact,
});

function uncountedRules(names: string[]): string {
  return names.length === 1
    ? "A rule on a malware research list matched it, but we don't count that rule as proof."
    : `${counted(names.length, "rule")} on a malware research list matched it, but we don't count those rules as proof.`;
}

function uncountedDetections(names: string[], besideOthers: boolean): string {
  const [, ...more] = names;
  if (besideOthers) {
    return more.length === 0
      ? `One more detection came from an extra antivirus list. ${FALSE_ALARMS}, so we don't count it.`
      : `${counted(names.length, "more detection")} came from extra antivirus lists. ${FALSE_ALARMS}, so we don't count them.`;
  }
  return more.length === 0
    ? `One extra antivirus list reacted to it. ${FALSE_ALARMS}, so one alone doesn't count.`
    : `Extra antivirus lists reacted to it, but we can't tell that two of them agree. ${FALSE_ALARMS}, so we don't count that.`;
}

function readYaraify(
  { clamav, rules }: Listed<Answers["yaraify"]>,
  graded: GradedRules,
  hash: string,
): LookupReading {
  const findings: Finding[] = [];
  const notes: Note[] = [];
  const ruleFact = (name: string) => yaraifyFact(hash, `Rule ${shown(name, NAME_LENGTH)}`);
  const antivirusFact = (label: string) => (name: string) =>
    yaraifyFact(hash, `${label}: ${shown(name, NAME_LENGTH)}`);

  const malicious = maliciousRulesByName(graded);
  const counting = rules.flatMap((name) => malicious.get(name) ?? []);
  const [firstRule, ...otherRules] = counting.map(({ name }) => ruleFact(name));
  if (firstRule) {
    findings.push({ signal: "listed-rule", proof: [firstRule, ...otherRules], rules: counting });
  }
  const uncounted = rules.filter((name) => !malicious.has(name));
  if (uncounted.length > 0) {
    notes.push({ text: uncountedRules(uncounted), proof: uncounted.map(ruleFact) });
  }

  const { official, agreeing, alone, unwanted } = sortAntivirusNames(clamav);
  const detections: Detection[] = [...official.map((name) => ({ name })), ...agreeing];
  const [firstName, ...otherNames] = detections.map(({ name, group }) =>
    antivirusFact(group ? `Third-party ClamAV name from ${group}` : "ClamAV name")(name),
  );
  if (firstName) {
    findings.push({ signal: "antivirus-detection", proof: [firstName, ...otherNames], detections });
  }
  if (alone.length > 0) {
    notes.push({
      text: uncountedDetections(alone, detections.length > 0),
      proof: alone.map(antivirusFact("Third-party ClamAV name")),
    });
  }
  if (unwanted.length > 0) {
    notes.push({
      text: "An antivirus program calls it possibly unwanted, which isn't the same as malware.",
      proof: unwanted.map(antivirusFact("ClamAV name")),
    });
  }
  if (rules.length === 0 && clamav.length === 0) {
    notes.push({
      text: "A malware research list has seen this file, and nothing there reacted to it. That list holds harmless files too.",
      proof: [yaraifyFact(hash, "Listed without a detection")],
    });
  }
  return { findings, notes };
}

function readCircl(
  { fileName, source, trust }: Listed<Answers["circl"]>,
  hash: string,
): LookupReading {
  const listing = circlFact(
    hash,
    [
      fileName === null ? "Listed" : `Listed as ${shown(fileName)}`,
      ...(source === null ? [] : [`from ${shown(source)}`]),
      ...(trust === null ? [] : [`trust ${trust} of 100`]),
    ].join(", "),
  );
  if (fileName === null && source === null && trust === null) {
    return said(
      "CIRCL's public list of known software has an entry for this file that says nothing about it, so we don't count it.",
      listing,
    );
  }
  if (trust !== null && trust < NO_OPINION_TRUST) {
    return said(
      "CIRCL's public list of known software has this file but gives it a low trust score.",
      listing,
    );
  }
  return { findings: [{ signal: "published-software", proof: [listing] }], notes: [] };
}

const said = (text: string, ...proof: ProofItem[]): LookupReading => ({
  findings: [],
  notes: [{ text, proof }],
});

function yaraifyReading(answer: Answers["yaraify"], graded: GradedRules, hash: string) {
  switch (answer.status) {
    case "listed":
      return readYaraify(answer, graded, hash);
    case "not-listed":
      return said("No malware list we asked has seen this file.");
    case "disabled":
      return said(`${LISTS_NOT_CHECKED} That lookup is switched off.`);
    case "unavailable":
      return said(`${LISTS_NOT_CHECKED} They didn't answer.`);
  }
}

function circlReading(answer: Answers["circl"], hash: string) {
  switch (answer.status) {
    case "listed":
      return readCircl(answer, hash);
    case "not-listed":
      return said("It isn't on CIRCL's public list of known software. Most files aren't.");
    case "disabled":
      return said("We didn't check CIRCL's public list of known software.");
    case "unavailable":
      return said("CIRCL's public list of known software didn't answer.");
  }
}

export function readLookup(
  lookup: LookupOutcome,
  graded: GradedRules,
  hash: string | undefined,
): LookupReading {
  if (hash === undefined) return said(LISTS_NOT_CHECKED);
  if (typeof lookup === "string") return said(`${LISTS_NOT_CHECKED} ${silence[lookup]}`);
  const readings = [yaraifyReading(lookup.yaraify, graded, hash), circlReading(lookup.circl, hash)];
  return {
    findings: readings.flatMap(({ findings }) => findings),
    notes: readings.flatMap(({ notes }) => notes),
  };
}
