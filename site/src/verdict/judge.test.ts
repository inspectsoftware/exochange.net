import { expect, test } from "vitest";
import { type Judgement, judge } from "./judge.ts";
import type { SignalId } from "./signals.ts";

const K1: SignalId = "listed-malware";
const K2_AND_K3: SignalId[] = ["rule-malicious", "listed-rule"];
const H: SignalId[] = [
  "rule-suspicious",
  "antivirus-detection",
  "disguised-name",
  "macro-autorun",
  "remote-content",
  "pdf-active",
  "script-dropper",
  "signature-mismatch",
  "embedded-program",
];
const C: SignalId[] = [
  "packed",
  "unsigned",
  "code-injection",
  "stored-secrets",
  "analysis-evasion",
];
const P1: SignalId = "published-software";
const everySignal: SignalId[] = [K1, ...K2_AND_K3, ...H, ...C, P1];

function planSays(signals: SignalId[], finished: boolean): Judgement {
  const has = (signal: SignalId) => signals.includes(signal);
  const ruleHit = K2_AND_K3.some(has);
  const weakSigns = signals.filter((signal) => C.includes(signal)).length;
  const fits: [boolean, Judgement["level"], boolean?][] = [
    [has(K1), "malicious"],
    [ruleHit && has(P1), "suspicious", true],
    [ruleHit, "malicious"],
    [H.some(has), "suspicious"],
    [weakSigns >= 3 && !has(P1), "suspicious"],
    [!finished, "not-analyzed"],
    [true, "no-known-threats"],
  ];
  const [, level = "not-analyzed", disputed = false] = fits.find(([applies]) => applies) ?? [];
  return { level, disputed };
}

const SHARED_MACHINE_TIMEOUT = 30_000;

test(
  "every combination of signals follows the ordered rules of the plan",
  () => {
    const wrong: unknown[] = [];
    let checked = 0;
    for (let mask = 0; mask < 2 ** everySignal.length; mask++) {
      const signals = everySignal.filter((_, index) => mask & (1 << index));
      for (const finished of [true, false]) {
        const actual = judge(new Set(signals), finished);
        const expected = planSays(signals, finished);
        checked++;
        if (actual.level !== expected.level || actual.disputed !== expected.disputed) {
          wrong.push({ signals, finished, actual, expected });
        }
      }
    }
    expect(wrong.slice(0, 5)).toEqual([]);
    expect(checked).toBe(2 ** 19);
  },
  SHARED_MACHINE_TIMEOUT,
);

test.each<[string, SignalId[], boolean, Judgement["level"], boolean]>([
  ["nothing found", [], true, "no-known-threats", false],
  ["nothing found, scan cut short", [], false, "not-analyzed", false],
  ["a malicious rule", ["rule-malicious"], false, "malicious", false],
  ["a rule hits published software", ["rule-malicious", P1], true, "suspicious", true],
  ["YARAify's rule hits published software", ["listed-rule", P1], true, "suspicious", true],
  ["listed malware is never softened", [K1, "rule-malicious", P1], true, "malicious", false],
  ["one strong sign", ["macro-autorun", P1], true, "suspicious", false],
  ["two weak signs", ["packed", "unsigned"], true, "no-known-threats", false],
  ["three weak signs", ["packed", "unsigned", "code-injection"], true, "suspicious", false],
  ["five weak signs in published software", [...C, P1], true, "no-known-threats", false],
  ["the harmless test file", ["test-file", P1], false, "malicious", false],
])("%s", (_name, signals, finished, level, disputed) => {
  expect(judge(new Set(signals), finished)).toEqual({ level, disputed });
});
