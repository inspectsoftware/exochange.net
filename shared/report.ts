import * as z from "zod/mini";
import { fileTypes } from "./contract.ts";

export const fileFormats = [
  "exe",
  "dll",
  "driver",
  "powershell",
  "javascript",
  "vbscript",
  "batch",
  "ooxml",
  "ole",
  "rtf",
  "pdf",
  "zip",
  "rar",
  "seven-zip",
  "cab",
  "iso",
  "msi",
  "gzip",
  "tar",
  "elf",
  "mach-o",
  "shortcut",
  "image",
  "html",
  "text",
  "unknown",
] as const;

const engineSignals = [
  "rule-malicious",
  "rule-suspicious",
  "disguised-name",
  "macro-autorun",
  "remote-content",
  "pdf-active",
  "script-dropper",
  "signature-mismatch",
  "embedded-program",
  "packed",
  "unsigned",
  "code-injection",
  "stored-secrets",
  "analysis-evasion",
] as const;

export const behaviourIds = [
  "injects-code",
  "logs-keystrokes",
  "captures-screen",
  "reads-clipboard",
  "reads-browser-passwords",
  "reads-wallets",
  "detects-debugger",
  "detects-virtual-machine",
  "starts-with-windows",
  "creates-task",
  "creates-service",
  "downloads-files",
  "talks-over-http",
  "runs-commands",
  "deletes-backups",
  "disables-security",
  "changes-privileges",
  "hides-code",
  "runs-macro",
  "loads-remote-template",
  "uses-dde",
  "runs-pdf-script",
] as const;

const format = z.enum(fileFormats);
const stageState = z.enum(["waiting", "done", "skipped", "failed", "timed-out"]);
const text = z.string();
const count = z.number();
const evidenceIds = z.array(text).check(z.minLength(1));
const embeddedFile = z.object({ name: text, size: count, format });

const proof = z.discriminatedUnion("kind", [
  z.object({ kind: z.literal("rule"), id: text, rule: text }),
  z.object({
    kind: z.literal("bytes"),
    id: text,
    origin: z.optional(text),
    offset: count,
    hex: text,
    text,
  }),
  z.object({
    kind: z.literal("code"),
    id: text,
    origin: z.optional(text),
    line: z.optional(count),
    text,
  }),
  z.object({ kind: z.literal("fact"), id: text, label: text, value: text }),
]);

const ruleMatch = z.object({
  key: text,
  name: text,
  source: text,
  author: text,
  licence: text,
  url: text,
  description: z.optional(text),
  reference: z.optional(text),
  grade: z.enum(["malicious", "suspicious", "ungraded"]),
  family: z.optional(text),
  part: z.optional(text),
  total: count,
  matches: z.array(z.object({ pattern: text, offset: count, length: count, hex: text, text })),
});

const pe = z.object({
  machine: text,
  subsystem: text,
  builtAt: z.optional(text),
  imageBase: count,
  entryPoint: count,
  dotnet: z.boolean(),
  sections: z.array(
    z.object({
      name: text,
      virtualAddress: count,
      virtualSize: count,
      rawOffset: count,
      rawSize: count,
      entropy: count,
      executable: z.boolean(),
      writable: z.boolean(),
    }),
  ),
  imports: z.array(z.object({ library: text, delayed: z.boolean(), functions: z.array(text) })),
  exports: z.array(text),
  exportsTruncated: z.optional(z.boolean()),
  resources: z.array(
    z.object({
      kind: text,
      name: text,
      language: count,
      offset: count,
      onlyInMemory: z.optional(z.boolean()),
      size: count,
    }),
  ),
  versionInfo: z.array(z.object({ name: text, value: text })),
  versionInfoTruncated: z.optional(z.boolean()),
  pdbPath: z.optional(text),
  overlay: z.optional(z.object({ offset: count, size: count, entropy: count })),
  richHeader: z.array(z.object({ tool: count, version: count, count })),
  signature: z.object({
    status: z.enum(["none", "matches", "mismatch", "unreadable"]),
    countersignedAt: z.optional(text),
    certificates: z.array(
      z.object({
        subject: text,
        issuer: text,
        serial: text,
        thumbprint: text,
        validFrom: z.optional(text),
        validTo: z.optional(text),
      }),
    ),
  }),
  packers: z.array(text),
});

const office = z.object({
  application: z.enum(["word", "excel", "powerpoint", "unknown"]),
  encrypted: z.boolean(),
  macros: z.array(
    z.object({
      name: text,
      autoRun: z.array(text),
      calls: z.array(text),
      source: text,
      truncated: z.boolean(),
    }),
  ),
  links: z.array(
    z.object({ kind: z.enum(["template", "object", "other"]), origin: text, target: text }),
  ),
  dde: z.array(z.object({ origin: text, command: text })),
  embedded: z.array(embeddedFile),
});

const pdf = z.object({
  version: text,
  encrypted: z.boolean(),
  objects: count,
  hiddenNames: count,
  actions: z.array(z.object({ object: text, trigger: text, action: text, target: text })),
  scripts: z.array(z.object({ object: text, source: text, truncated: z.boolean() })),
  embedded: z.array(embeddedFile),
});

const script = z.object({
  layers: z.array(z.object({ method: text, text, truncated: z.boolean() })),
  techniques: z.array(text),
});

export const report = z.object({
  schema: z.literal(1),
  engine: z.object({ version: text, rulepack: text }),
  file: z.object({ name: text, size: count, kind: z.enum(fileTypes), format }),
  hashes: z.object({
    md5: text,
    sha1: text,
    sha256: text,
    imphash: z.optional(text),
    authentihash: z.optional(text),
    ssdeep: z.optional(text),
    tlsh: z.optional(text),
  }),
  stages: z.object({
    type: stageState,
    structure: stageState,
    rules: stageState,
    strings: stageState,
  }),
  gaps: z.array(z.enum(["unsupported", "encrypted", "damaged", "unpacking-stopped"])),
  parts: z.array(z.object({ name: text, format, size: count, sha256: text })),
  evidence: z.array(proof),
  signals: z.array(z.object({ id: z.enum(engineSignals), evidence: evidenceIds })),
  behaviours: z.array(z.object({ id: z.enum(behaviourIds), evidence: evidenceIds })),
  rules: z.array(ruleMatch),
  pe: z.optional(pe),
  office: z.optional(office),
  pdf: z.optional(pdf),
  script: z.optional(script),
  strings: z.object({
    total: count,
    kept: z.array(
      z.object({
        origin: z.optional(text),
        offset: count,
        encoding: z.enum(["ascii", "utf16"]),
        text,
      }),
    ),
  }),
  indicators: z.array(
    z.object({
      kind: z.enum([
        "url",
        "domain",
        "ipv4",
        "ipv6",
        "email",
        "file-path",
        "registry-key",
        "wallet",
      ]),
      value: text,
      origin: z.optional(text),
    }),
  ),
});

export type Report = z.infer<typeof report>;
export type Proof = Report["evidence"][number];
export type EngineSignal = (typeof engineSignals)[number];
export type BehaviourId = (typeof behaviourIds)[number];
export type FileFormat = (typeof fileFormats)[number];
export type RuleMatch = Report["rules"][number];
export type Indicator = Report["indicators"][number];
