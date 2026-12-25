import type { ProofItem } from "../../verdict/index.ts";
import { hexNumber } from "./file-words.ts";

const placeIn = (origin: string | undefined, place: string) =>
  [origin, place].filter(Boolean).join(", ");

export function proofLine(item: ProofItem): string {
  if (item.from === "lookup") return `${item.source}: ${item.fact}`;
  const { evidence } = item;
  switch (evidence.kind) {
    case "rule":
      return `Rule ${item.rule?.name ?? evidence.rule}`;
    case "bytes":
      return `${placeIn(evidence.origin, hexNumber(evidence.offset))}: ${evidence.text}`;
    case "code":
      return `${placeIn(evidence.origin, evidence.line === undefined ? "" : `line ${evidence.line}`)}: ${evidence.text}`;
    case "fact":
      return `${evidence.label}: ${evidence.value}`;
  }
}
