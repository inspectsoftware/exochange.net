import { type FamilyKind, type FamilySlug, families } from "../../../shared/families.ts";
import type { Report } from "../../../shared/report.ts";
import { visibleName } from "../scanner/file-name.ts";
import { defang } from "./defang.ts";
import type { ObjectFactory, StixObject } from "./stix-objects.ts";
import type { FoundValue, Observation } from "./stix-observables.ts";
import { techniquesOf } from "./techniques.ts";
import type { ExportedVerdict } from "./verdict.ts";

type ThreatLevel = "malicious" | "suspicious";
type ThreatSource = {
  report: Report;
  level: ThreatLevel;
  verdict: ExportedVerdict;
  scannedFile: Observation;
  foundValues: FoundValue[];
  observedData: StixObject;
};

const LOW_CONFIDENCE = 15;
const POSSIBLY_TRUE = 50;
const PROBABLY_TRUE = 70;

const ratings: Record<ThreatLevel, { indicatorType: string; confidence: number }> = {
  malicious: { indicatorType: "malicious-activity", confidence: PROBABLY_TRUE },
  suspicious: { indicatorType: "anomalous-activity", confidence: POSSIBLY_TRUE },
};

const malwareTypes: Record<FamilyKind, string> = {
  stealer: "spyware",
  "remote-access": "remote-access-trojan",
  loader: "downloader",
  ransomware: "ransomware",
};

const attackReference = (id: string) => ({ source_name: "mitre-attack", external_id: id });

const ruleReferences = ({ rules }: Report) =>
  [...new Map(rules.map((rule) => [rule.key, rule])).values()]
    .filter(({ grade }) => grade !== "ungraded")
    .map(({ name, source, author, licence, url }) => ({
      source_name: source,
      external_id: name,
      description: `YARA rule by ${author}, ${licence}`,
      url,
    }));

function malwareProperties(slug: FamilySlug): object {
  const { name, kind, attack } = families[slug];
  return {
    name,
    is_family: true,
    malware_types: [malwareTypes[kind]],
    description: "The family named by the malware rules that matched this file.",
    ...(attack.length > 0 && { external_references: attack.map(attackReference) }),
  };
}

export function threatObjects(
  source: ThreatSource,
  { create, relate }: ObjectFactory,
): StixObject[] {
  const { report, level, verdict, scannedFile, foundValues, observedData } = source;
  const { indicatorType, confidence } = ratings[level];
  const matchedRules = ruleReferences(report);
  const createIndicator = (pattern: string, properties: object) =>
    create("indicator", {
      ...properties,
      pattern,
      pattern_type: "stix",
      valid_from: observedData.created,
    });

  const fileIndicator = createIndicator(scannedFile.pattern, {
    name: `File rated ${level}: ${report.hashes.sha256}`,
    description: [
      `exochange rated this file ${level}. This is an automatic result that no person reviewed.`,
      ...verdict.reasons.map(({ claim }) => `- ${claim}`),
    ].join("\n"),
    indicator_types: [indicatorType],
    confidence,
    ...(matchedRules.length > 0 && { external_references: matchedRules }),
  });
  const valueIndicators = foundValues.map(({ indicator, observation }) =>
    createIndicator(observation.pattern, {
      name: visibleName(defang(indicator.value, indicator.kind)),
      description: `Found inside a file rated ${level}. exochange did not check whether this value is harmful by itself, and harmless ones are common.`,
      indicator_types: ["unknown"],
      confidence: LOW_CONFIDENCE,
    }),
  );
  const techniques = techniquesOf(report).map(({ id, name }) =>
    create("attack-pattern", { name, external_references: [attackReference(id)] }),
  );
  const malware = verdict.family ? [create("malware", malwareProperties(verdict.family))] : [];

  return [
    fileIndicator,
    ...valueIndicators,
    ...malware,
    ...techniques,
    ...malware.map((target) => relate(fileIndicator, "indicates", target, confidence)),
    ...techniques.map((target) => relate(fileIndicator, "indicates", target, POSSIBLY_TRUE)),
    ...[fileIndicator, ...valueIndicators].map((indicator) =>
      relate(indicator, "based-on", observedData),
    ),
  ];
}
