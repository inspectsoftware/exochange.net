import type { CountRequest } from "../../../shared/contract.ts";
import { type SignalClass, type SignalId, signalClasses } from "./signals.ts";

export type VerdictLevel = CountRequest["verdict"];
export type Judgement = { level: VerdictLevel; disputed: boolean };

const WEAK_SIGNS_THAT_ADD_UP = 3;
const doubtedForPublishedSoftware: ReadonlySet<SignalId> = new Set<SignalId>([
  "rule-malicious",
  "listed-rule",
]);

export function judge(fired: ReadonlySet<SignalId>, finished: boolean): Judgement {
  const of = (wanted: SignalClass) => [...fired].filter((id) => signalClasses[id] === wanted);
  const decisive = of("decisive");
  const published = fired.has("published-software");

  if (decisive.length > 0) {
    const disputed = published && decisive.every((id) => doubtedForPublishedSoftware.has(id));
    return { level: disputed ? "suspicious" : "malicious", disputed };
  }
  const weakSignsAddUp = of("context").length >= WEAK_SIGNS_THAT_ADD_UP && !published;
  if (of("strong").length > 0 || weakSignsAddUp) return { level: "suspicious", disputed: false };
  return { level: finished ? "no-known-threats" : "not-analyzed", disputed: false };
}
