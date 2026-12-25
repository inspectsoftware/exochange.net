import type { FamilyKind } from "../../../shared/families.ts";
import { type FamilySlug, families, type GuideSlug } from "../../../shared/families.ts";
import type { Report } from "../../../shared/report.ts";
import type { LookupOutcome } from "../scanner/api.ts";
import type { Problem } from "../scanner/scan-problem.ts";
import { explanations } from "./explanations.ts";
import { type Finding, familiesOf, findingsIn, type Note, type Proofs } from "./findings.ts";
import { judge, type VerdictLevel } from "./judge.ts";
import { type GradedRules, readLookup } from "./lookup.ts";
import { type SignalId, signalClasses, signalOrder } from "./signals.ts";
import { guideOf, type Step, stepsFor } from "./steps.ts";
import { isTestFile, testFileFinding } from "./test-file.ts";
import { causeOf } from "./unfinished.ts";
import { counted, uncapitalized, unique } from "./words.ts";

export type Subject = { report: Report } | { hash?: string };

export type Reason = { signal: SignalId; claim: string; detail: string; proof: Proofs };

export type Result = {
  level: VerdictLevel;
  finished: boolean;
  title: string;
  summary: string;
  harmlessTest: boolean;
  family?: FamilySlug;
  familyPage: boolean;
  reasons: Reason[];
  notes: Note[];
  steps: Step[];
  guide?: GuideSlug;
};

const titles: Record<VerdictLevel, string> = {
  malicious: "Malicious",
  suspicious: "Suspicious",
  "no-known-threats": "No known threats found",
  "not-analyzed": "Couldn't analyze",
};

const kindMeanings: Record<FamilyKind, string> = {
  stealer: "malware that steals passwords and accounts",
  "remote-access": "malware that lets someone else control a computer",
  loader: "malware that brings in other malware",
  ransomware: "malware that locks files and demands money",
};

const RULE_MAY_BE_WRONG = "A rule that matches known software may simply be wrong.";

const signatureNotes: Partial<Record<NonNullable<Report["pe"]>["signature"]["status"], string>> = {
  matches:
    "The signature matches the file, which only shows that nobody changed it since. We can't tell whether it was stolen or withdrawn.",
  unreadable: "It has a signature that we couldn't read.",
};

function maliciousSummary(fired: ReadonlySet<SignalId>, named: FamilySlug[]): string {
  const [family, ...others] = named;
  if (family && others.length > 0) {
    return "It matches rules for more than one family of malware, so we can't say which one it is.";
  }
  if (family) {
    const { name, kind } = families[family];
    return `It matches patterns that researchers found in ${name}, ${kindMeanings[kind]}.`;
  }
  return fired.has("rule-malicious") || fired.has("listed-rule")
    ? "It matches patterns that researchers found in known malware."
    : "A public malware collection lists this exact file.";
}

const isAntivirusDetection = ({ detections = [] }: Finding) =>
  detections.some(({ group }) => group === undefined);

function suspiciousSummary(findings: readonly Finding[], disputed: boolean): string {
  if (disputed) {
    return "Our sources disagree about this file: a malware rule matches it, but a list of known software has it.";
  }
  if (findings.some(isAntivirusDetection)) {
    return "An antivirus program calls this exact file malware, but we couldn't confirm it ourselves.";
  }
  const fired = new Set(findings.map(({ signal }) => signal));
  const signs = [...fired].filter((signal) => signalClasses[signal] === "strong").length;
  return signs > 0
    ? `We found ${uncapitalized(counted(signs, "warning sign"))}, but that isn't proof that it is malware.`
    : "None of its warning signs means much alone, but together they call for care.";
}

const explain = (finding: Finding, report: Report | undefined): Reason => ({
  signal: finding.signal,
  ...explanations[finding.signal](finding, report),
  proof: finding.proof,
});

const byWeight = (left: Finding, right: Finding) =>
  signalOrder.indexOf(left.signal) - signalOrder.indexOf(right.signal);

export function decide(
  subject: Subject,
  lookup: LookupOutcome,
  graded: GradedRules,
  problem?: Problem,
  pages: ReadonlySet<FamilySlug> = new Set(),
): Result {
  const report = "report" in subject ? subject.report : undefined;
  const hash = "report" in subject ? subject.report.hashes.sha256 : subject.hash;
  const lists = readLookup(lookup, graded, hash);
  const found = [...(report ? findingsIn(report) : []), ...lists.findings];
  const harmlessTest = isTestFile(hash, report);
  const findings = harmlessTest ? [testFileFinding(hash, found)] : found.toSorted(byWeight);

  const fired = new Set(findings.map(({ signal }) => signal));
  const cause = causeOf({ report, hash, lookup, problem });
  const { level, disputed } = judge(fired, cause === undefined);

  const named =
    level === "malicious"
      ? familiesOf(
          findings
            .filter(({ signal }) => signalClasses[signal] === "decisive")
            .flatMap(({ rules = [] }) => rules),
        )
      : [];
  const [family, ...otherFamilies] = named;
  const situation = {
    level,
    harmlessTest,
    disputed,
    kinds: unique(named.map((slug) => families[slug].kind)),
    fired,
    cause,
  };
  const guide = guideOf(situation);

  const summaries: Record<VerdictLevel, () => string> = {
    malicious: () => maliciousSummary(fired, named),
    suspicious: () => suspiciousSummary(findings, disputed),
    "no-known-threats": () =>
      "Nothing we found points to known malware. That doesn't prove it is safe.",
    "not-analyzed": () => cause?.summary ?? "",
  };
  const signature = report?.pe && signatureNotes[report.pe.signature.status];
  const incomplete = level !== "not-analyzed" && !harmlessTest ? cause?.summary : undefined;

  const ownNotes = (...texts: (string | undefined)[]): Note[] =>
    texts.flatMap((text) => (text === undefined ? [] : [{ text, proof: [] }]));

  return {
    level,
    finished: cause === undefined,
    title: harmlessTest ? "This is a harmless test file" : titles[level],
    summary: harmlessTest
      ? "This is the EICAR test file, made so that people can see whether their antivirus reacts."
      : summaries[level](),
    harmlessTest,
    ...(family && otherFamilies.length === 0 && { family }),
    familyPage: family !== undefined && otherFamilies.length === 0 && pages.has(family),
    reasons: findings.map((finding) => explain(finding, report)),
    notes: [
      ...ownNotes(disputed ? RULE_MAY_BE_WRONG : undefined, incomplete),
      ...lists.notes,
      ...ownNotes(signature),
    ],
    steps: stepsFor(situation),
    ...(guide && { guide }),
  };
}
