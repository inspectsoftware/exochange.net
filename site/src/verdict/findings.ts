import { type FamilySlug, families } from "../../../shared/families.ts";
import type { Proof, Report, RuleMatch } from "../../../shared/report.ts";
import type { SignalId } from "./signals.ts";
import { groupBy, unique } from "./words.ts";

export type ProofItem =
  | { from: "file"; evidence: Proof; rule?: RuleMatch }
  | { from: "lookup"; source: string; link: string; fact: string };
export type Proofs = [ProofItem, ...ProofItem[]];

export type NamedRule = { name: string; family?: FamilySlug };
export type Detection = { name: string; group?: string };
export type Finding = {
  signal: SignalId;
  proof: Proofs;
  rules?: NamedRule[];
  matches?: RuleMatch[];
  detections?: Detection[];
};
export type Note = { text: string; proof: ProofItem[] };

const isFamily = (name: string | undefined): name is FamilySlug =>
  name !== undefined && Object.hasOwn(families, name);

export const namedRule = (name: string, family: string | undefined): NamedRule =>
  isFamily(family) ? { name, family } : { name };

export const familiesOf = (rules: readonly NamedRule[]): FamilySlug[] =>
  unique(rules.flatMap(({ family }) => family ?? []));

const withoutDetails = (id: string): ProofItem => ({
  from: "file",
  evidence: { kind: "fact", id, label: "Scanner", value: "Reported this without details" },
});

export function proofIn(report: Report): (evidenceIds: readonly string[]) => Proofs {
  const evidenceById = new Map(report.evidence.map((evidence) => [evidence.id, evidence]));
  const matchesByKey = groupBy(report.rules, ({ key }) => key);

  return (evidenceIds) => {
    const shownMatches = new Set<RuleMatch>();
    const [first, ...rest] = evidenceIds.flatMap((id): ProofItem[] => {
      const evidence = evidenceById.get(id);
      if (!evidence) return [withoutDetails(id)];
      const matches = evidence.kind === "rule" ? matchesByKey.get(evidence.rule) : undefined;
      if (!matches) return [{ from: "file", evidence }];
      const fresh = matches.filter((match) => !shownMatches.has(match));
      for (const match of fresh) shownMatches.add(match);
      return fresh.map((rule) => ({ from: "file", evidence, rule }));
    });
    return [first ?? withoutDetails("none"), ...rest];
  };
}

const gradeBehind: Partial<Record<SignalId, RuleMatch["grade"]>> = {
  "rule-malicious": "malicious",
  "rule-suspicious": "suspicious",
};

export function findingsIn(report: Report): Finding[] {
  const prove = proofIn(report);
  return [...groupBy(report.signals, ({ id }) => id)].map(([signal, reported]) => {
    const matches = report.rules.filter(({ grade }) => grade === gradeBehind[signal]);
    const rules = [...new Map(matches.map((match) => [match.key, match])).values()];
    return {
      signal,
      proof: prove(unique(reported.flatMap(({ evidence }) => evidence))),
      matches,
      rules: rules.map(({ name, family }) => namedRule(name, family)),
    };
  });
}
