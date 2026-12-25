import type { Indicator, Report } from "../../../../shared/report.ts";
import { defang } from "../../export/defang.ts";
import { indicatorsAsText } from "../../export/indicators-text.ts";
import { techniqueUrl } from "../../knowledge/attack.ts";
import {
  type Behaviour,
  behavioursIn,
  gapNames,
  stageNames,
  stateNames,
} from "../../verdict/index.ts";
import type { Hashes } from "../messages.ts";
import { officeSections, pdfSections, scriptSections } from "./document-sections.ts";
import { exactSize, formatNames, hexNumber, sizeText } from "./file-words.ts";
import { programSections } from "./program-sections.ts";
import { proofLine } from "./proof-line.ts";
import { wholeNumber } from "./screen-text.ts";
import type { Block, Fact, Section } from "./section.ts";
import { type Cell, table } from "./table.ts";

export type Checked = {
  file?: { name: string; size: number };
  hashes: Partial<Hashes>;
  report?: Report;
};

const hasContent = (block: Block): boolean => {
  if (block.kind === "table") return block.total > 0;
  if (block.kind === "facts") return block.facts.length > 0;
  if (block.kind === "code") return block.listings.length > 0;
  if (block.kind === "rules") return block.rules.length > 0;
  return true;
};

const holdsFindings = ({ blocks }: Section): boolean =>
  blocks.some(({ kind }) => kind !== "text" && kind !== "copy");

const hashNames = [
  ["sha256", "SHA-256"],
  ["sha1", "SHA-1"],
  ["md5", "MD5"],
  ["imphash", "Imphash"],
  ["authentihash", "Authentihash"],
  ["ssdeep", "ssdeep"],
  ["tlsh", "TLSH"],
] as const satisfies [keyof Report["hashes"], string][];

export function hashFacts({ hashes, report }: Checked): Fact[] {
  const known: { [key in keyof Report["hashes"]]?: string | undefined } = {
    ...hashes,
    ...report?.hashes,
  };
  return hashNames.flatMap(([key, label]) => {
    const value = known[key];
    return value ? [{ label, value: { text: value, exact: true, code: true }, copy: value }] : [];
  });
}

export const hashesAsText = (checked: Checked): string =>
  hashFacts(checked)
    .map(({ label, copy }) => `${label}: ${copy}`)
    .join("\n");

const stagesShown = ["structure", "rules", "strings"] as const;

function stageFacts({ stages, gaps }: Report): Fact[] {
  const locked = gaps.includes("encrypted");
  return [
    ...stagesShown.map((stage) => ({
      label: stageNames[stage],
      value:
        stage === "structure" && locked
          ? "Stopped, locked with a password"
          : stateNames[stages[stage]],
    })),
    ...gaps
      .filter((gap) => gap !== "encrypted")
      .map((gap) => ({ label: "Limit", value: gapNames[gap] })),
  ];
}

export function fileFacts({ file, report }: Checked): Fact[] {
  const aboutFile: Fact[] = file
    ? [
        { label: "Name", value: { text: file.name, exact: true } },
        { label: "Size", value: exactSize(file.size) },
      ]
    : [];
  if (!report) return aboutFile;
  const { version, rulepack } = report.engine;
  return [
    ...aboutFile,
    { label: "Type", value: formatNames[report.file.format] },
    ...stageFacts(report),
    { label: "Scanner version", value: { text: version, exact: true } },
    { label: "Rule pack", value: { text: rulepack, exact: true, code: true } },
  ];
}

const facts = (id: string, title: string, list: Fact[]): Section => ({
  id,
  title,
  blocks: [{ kind: "facts", facts: list }],
});

const PROOFS_IN_ROW = 3;

const behaviours = (found: Behaviour[]): Section => ({
  id: "behaviors",
  title: "What it can do",
  count: found.length,
  blocks: [
    table("What it can do", found, [
      ["Ability", ({ title }) => title, "wide"],
      [
        "ATT&CK technique",
        ({ technique }) => ({
          text: `${technique.id} ${technique.name}`,
          exact: true,
          href: techniqueUrl(technique.id),
        }),
      ],
      ["What that means", ({ meaning }) => meaning, "wide"],
      ["Proof", ({ proof }) => proof.slice(0, PROOFS_IN_ROW).map(proofLine).join("; "), "wide"],
    ]),
  ],
});

const rules = ({ rules: matched }: Report): Section => ({
  id: "rules",
  title: "Rule matches",
  count: matched.length,
  blocks: [{ kind: "rules", rules: matched }],
});

const parts = ({ parts: found }: Report): Section => ({
  id: "parts",
  title: "Files taken out of it",
  count: found.length,
  blocks: [
    table("Files taken out of it", found, [
      ["Name", ({ name }) => ({ text: name, name: true }), "wide"],
      ["Type", ({ format }) => formatNames[format]],
      ["Size", ({ size }) => sizeText(size)],
      ["SHA-256", ({ sha256 }) => ({ text: sha256, exact: true, code: true })],
    ]),
  ],
});

const MOST_INDICATORS_KEPT = 2_000;

const placeOf = ({ origin }: { origin?: string | undefined }): Cell =>
  origin ? { text: origin, name: true } : "The file";

const indicatorNames: Record<Indicator["kind"], string> = {
  url: "Web address",
  domain: "Domain",
  ipv4: "IPv4 address",
  ipv6: "IPv6 address",
  email: "Email address",
  "file-path": "File path",
  "registry-key": "Registry key",
  wallet: "Crypto wallet",
};

function indicators(report: Report): Section {
  const kinds = [...new Set(report.indicators.map(({ kind }) => kind))];
  return {
    id: "indicators",
    title: "Addresses and traces",
    count: report.indicators.length,
    blocks: [
      {
        kind: "text",
        text: "Addresses are written so that nobody opens them by accident, such as hxxp and [.]. Harmless files hold addresses too, so one on this list isn't bad by itself.",
      },
      {
        kind: "copy",
        choices: [
          { label: "Copy as shown", text: () => indicatorsAsText(report) },
          {
            label: "Copy real, working addresses",
            text: () => indicatorsAsText(report, "live"),
          },
        ],
      },
      table<Indicator>(
        "Addresses and traces",
        report.indicators,
        [
          ["Kind", ({ kind }) => indicatorNames[kind]],
          [
            "Value",
            ({ value, kind }) => ({ text: defang(value, kind), exact: true, code: true }),
            "wide",
          ],
          ["Found in", placeOf],
        ],
        {
          ...(report.indicators.length >= MOST_INDICATORS_KEPT && {
            note: `We keep the first ${wholeNumber(MOST_INDICATORS_KEPT)} addresses and traces, so this file may hold more.`,
          }),
          search: { label: "Search addresses and traces", text: ({ value }) => value },
          filter: {
            label: "Kind",
            choices: Object.fromEntries(
              kinds.map((wanted) => [
                indicatorNames[wanted],
                ({ kind }: Indicator) => kind === wanted,
              ]),
            ),
          },
        },
      ),
    ],
  };
}

function strings({ strings: { kept, total } }: Report): Section {
  return {
    id: "strings",
    title: "Text in the file",
    count: total,
    blocks: [
      table(
        "Text in the file",
        kept,
        [
          ["Offset", ({ offset }) => ({ text: hexNumber(offset), exact: true, code: true })],
          ["Encoding", ({ encoding }) => encodingNames[encoding]],
          ["Text", ({ text }) => ({ text, code: true }), "wide"],
          ["Found in", placeOf],
        ],
        {
          search: { label: "Search the text", text: ({ text }) => text },
          filter: {
            label: "Encoding",
            choices: {
              [encodingNames.ascii]: ({ encoding }) => encoding === "ascii",
              [encodingNames.utf16]: ({ encoding }) => encoding === "utf16",
            },
          },
          ...(total > kept.length && {
            note: `The file holds ${wholeNumber(total)} pieces of text. We keep ${wholeNumber(kept.length)} of them.`,
          }),
        },
      ),
    ],
  };
}

const encodingNames = { ascii: "ASCII", utf16: "UTF-16" };

export function sectionsOf(checked: Checked): Section[] {
  const { report } = checked;
  const all: Section[] = [
    {
      id: "fingerprints",
      title: "Fingerprints",
      blocks: [
        { kind: "facts", facts: hashFacts(checked) },
        { kind: "copy", choices: [{ label: "Copy all", text: () => hashesAsText(checked) }] },
      ],
    },
    facts("file", "File", fileFacts(checked)),
    ...(report
      ? [
          behaviours(behavioursIn(report)),
          rules(report),
          ...programSections(report),
          ...officeSections(report),
          ...pdfSections(report),
          ...scriptSections(report),
          parts(report),
          indicators(report),
          strings(report),
        ]
      : []),
  ];
  return all
    .map((section) => ({ ...section, blocks: section.blocks.filter(hasContent) }))
    .filter(holdsFindings);
}
