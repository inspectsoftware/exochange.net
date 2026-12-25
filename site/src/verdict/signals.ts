import type { EngineSignal } from "../../../shared/report.ts";

export type SignalId =
  | EngineSignal
  | "listed-malware"
  | "listed-rule"
  | "antivirus-detection"
  | "published-software"
  | "test-file";

export type SignalClass = "decisive" | "strong" | "context" | "published";

export const signalClasses: Record<SignalId, SignalClass> = {
  "test-file": "decisive",
  "listed-malware": "decisive",
  "rule-malicious": "decisive",
  "listed-rule": "decisive",
  "rule-suspicious": "strong",
  "antivirus-detection": "strong",
  "disguised-name": "strong",
  "macro-autorun": "strong",
  "remote-content": "strong",
  "pdf-active": "strong",
  "script-dropper": "strong",
  "signature-mismatch": "strong",
  "embedded-program": "strong",
  packed: "context",
  unsigned: "context",
  "code-injection": "context",
  "stored-secrets": "context",
  "analysis-evasion": "context",
  "published-software": "published",
};

export const signalOrder = Object.keys(signalClasses) as SignalId[];
