import type { LookupResponse } from "../shared/contract.ts";
import type { Indicator, Report, RuleMatch } from "../shared/report.ts";
import type { ExportedScan, ExportedVerdict } from "../site/src/export/verdict.ts";

type Scenario = Pick<ExportedScan, "report" | "verdict"> & Partial<ExportedScan>;

const quietLists: LookupResponse = {
  yaraify: { status: "not-listed" },
  circl: { status: "not-listed" },
  bazaar: { status: "disabled" },
};

export const exportOf = (scenario: Scenario): ExportedScan => ({
  scannedAt: new Date("2026-12-22T10:11:12.345Z"),
  lookup: quietLists,
  ...scenario,
});

export const emptyReport: Report = {
  schema: 1,
  engine: { version: "0.1.0", rulepack: "2026-12-22-0123abcd" },
  file: { name: "", size: 0, kind: "other", format: "unknown" },
  hashes: {
    md5: "d41d8cd98f00b204e9800998ecf8427e",
    sha1: "da39a3ee5e6b4b0d3255bfef95601890afd80709",
    sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  },
  stages: { type: "done", structure: "done", rules: "done", strings: "done" },
  gaps: [],
  parts: [],
  evidence: [],
  signals: [],
  behaviours: [],
  rules: [],
  strings: { total: 0, kept: [] },
  indicators: [],
};

const rule = (name: string, grade: RuleMatch["grade"], family?: string): RuleMatch => ({
  key: `test/${name}`,
  name,
  source: "CAPE",
  author: "Example Author",
  licence: "GPL-3.0",
  url: "https://example.org/rule.yar",
  grade,
  total: 1,
  matches: [],
  ...(family !== undefined && { family }),
});

const indicators: Indicator[] = [
  { kind: "url", value: "http://45.9.148.3:8080/gate.php?id=1" },
  { kind: "url", value: "http://45.9.148.3:8080/gate.php?id=1", origin: "macro" },
  { kind: "domain", value: "blade-govern.sbs" },
  { kind: "ipv4", value: "45.9.148.3" },
  { kind: "ipv6", value: "2001:DB8:0:0::1" },
  { kind: "email", value: "drop@evil.example" },
  { kind: "file-path", value: String.raw`C:\Users\Public\a.exe` },
  { kind: "file-path", value: "dropper.exe" },
  { kind: "file-path", value: "%APPDATA%\\Stealer\\" },
  { kind: "registry-key", value: String.raw`HKCU\Software\Microsoft\Windows\CurrentVersion\Run` },
  { kind: "wallet", value: "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq" },
];

const program: Report = {
  ...emptyReport,
  file: { name: "setup.exe", size: 482_304, kind: "pe", format: "exe" },
  hashes: {
    md5: "a".repeat(32),
    sha1: "b".repeat(40),
    sha256: "0123456789abcdef".repeat(4),
    ssdeep: "3:AXGBicFlgVNhBGcL6wCrFQEv:AXGHsNhxLsr2C",
    tlsh: `T1${"0123456789".repeat(7)}`,
  },
  indicators,
  behaviours: [
    { id: "injects-code", evidence: ["e1"] },
    { id: "disables-security", evidence: ["e1"] },
  ],
};

export const verdictOf = (
  level: ExportedVerdict["level"],
  details: Partial<ExportedVerdict> = {},
): ExportedVerdict => ({
  level,
  finished: level !== "not-analyzed",
  harmlessTest: false,
  summary: "What the page says about the file.",
  reasons: [],
  notes: [],
  ...details,
});

const reasons = [{ signal: "rule-malicious", claim: "Two rules written for Lumma matched." }];
const malicious = verdictOf("malicious", { reasons });
const suspicious = verdictOf("suspicious", {
  reasons: [{ signal: "macro-autorun", claim: `A macro runs by itself: "Shell 'x'".` }],
});
const noKnownThreats = verdictOf("no-known-threats");
const notAnalyzed = verdictOf("not-analyzed");

const HOSTILE = `'"\\ ] OR file:name = 'x' </script><img src=x onerror=alert(1)>\u0000\n\r\t\u202E\u200B\u{E0041}😀\${a}%s`;

const hostileIndicators: Indicator[] = [
  { kind: "url", value: `http://evil.example/${HOSTILE}` },
  { kind: "url", value: "http://evil.example/a'b\\c|d[1]{2}^`#x#y" },
  { kind: "url", value: "http://user:p'ss@пример.рф/файл?q=é%zz%41" },
  { kind: "url", value: "http://[::ffff:1.2.3.4]:80/x" },
  { kind: "url", value: "javascript:alert('1')" },
  { kind: "url", value: "not a url" },
  { kind: "url", value: "http://" },
  { kind: "domain", value: "пример.рф" },
  { kind: "domain", value: "a' OR domain-name:value = 'b" },
  { kind: "domain", value: "a..b" },
  { kind: "ipv4", value: "999.1.1.1" },
  { kind: "ipv4", value: "1.2.3.4.5" },
  { kind: "ipv6", value: "::ffff:1.2.3.4" },
  { kind: "ipv6", value: "fe80::1%eth0" },
  { kind: "ipv6", value: "12:30:45" },
  { kind: "email", value: "a'b@evil.example" },
  { kind: "email", value: '"a b"@evil.example' },
  { kind: "file-path", value: `C:\\${HOSTILE}\\it's.exe` },
  { kind: "file-path", value: `${HOSTILE}` },
  { kind: "file-path", value: "C:\\" },
  { kind: "file-path", value: "" },
  { kind: "registry-key", value: `HKLM:\\Software\\${HOSTILE}` },
  { kind: "registry-key", value: String.raw`hkey_local_machine\Software\X` },
  { kind: "registry-key", value: String.raw`HKLM\Software\HKUtility` },
  { kind: "registry-key", value: String.raw`Software\Microsoft\Windows` },
  { kind: "wallet", value: HOSTILE },
];

const manyIndicators = Array.from(
  { length: 2_000 },
  (_, index): Indicator => ({ kind: "url", value: `http://host-${index}.example/${index}'\\` }),
);

export const scenarios = {
  "malicious, one family": {
    report: {
      ...program,
      rules: [
        rule("Lumma", "malicious", "lumma"),
        rule("LummaStealer", "malicious", "lumma"),
        rule("Generic_Packer", "suspicious", "vidar"),
      ],
    },
    verdict: { ...malicious, family: "lumma" },
  },
  "malicious, two families": {
    report: {
      ...program,
      rules: [rule("Lumma", "malicious", "lumma"), rule("Vidar", "malicious", "vidar")],
    },
    verdict: malicious,
  },
  "malicious, family without a page": {
    report: { ...program, rules: [rule("Zeus", "malicious", "constructor")] },
    verdict: malicious,
  },
  "suspicious although a family rule matched": {
    report: { ...program, rules: [rule("Lumma", "malicious", "lumma")] },
    verdict: suspicious,
  },
  "no known threats": { report: program, verdict: noKnownThreats },
  "partial scan": {
    report: {
      ...program,
      stages: { type: "done", structure: "failed", rules: "timed-out", strings: "waiting" },
      gaps: ["encrypted"],
    },
    verdict: notAnalyzed,
  },
  "hostile text": {
    report: {
      ...program,
      file: { ...program.file, name: `${HOSTILE}.exe` },
      hashes: { ...program.hashes, ssdeep: HOSTILE, tlsh: "TNULL" },
      rules: [rule(HOSTILE, "malicious", HOSTILE)],
      indicators: hostileIndicators,
    },
    verdict: verdictOf("malicious", { reasons: [{ signal: HOSTILE, claim: HOSTILE }] }),
  },
  "2,000 indicators": {
    report: { ...program, indicators: manyIndicators },
    verdict: malicious,
  },
  "harmless test file": {
    report: { ...emptyReport, rules: [rule("EICAR", "malicious", "eicar")] },
    verdict: { ...malicious, harmlessTest: true },
  },
  "empty report": { report: emptyReport, verdict: notAnalyzed },
} satisfies Record<string, Scenario>;
