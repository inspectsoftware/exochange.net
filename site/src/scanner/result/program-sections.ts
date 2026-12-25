import type { Report } from "../../../../shared/report.ts";
import { exactSize, hexNumber, timeText } from "./file-words.ts";
import { wholeNumber } from "./screen-text.ts";
import type { Fact, Section } from "./section.ts";
import { type Cell, table } from "./table.ts";

type Program = NonNullable<Report["pe"]>;
type ImportedFunction = { library: string; name: string; delayed: boolean };

const HIGHEST_ENTROPY = 8;
const LANGUAGE_DIGITS = 4;

const number = (value: number): Cell => ({ text: hexNumber(value), exact: true, code: true });
const named = (text: string): Cell => ({ text, name: true, code: true });
const entropyCell = (entropy: number): Cell => ({
  text: entropy.toFixed(2),
  exact: true,
  code: true,
  share: entropy / HIGHEST_ENTROPY,
});

function header(program: Program): Section {
  const { machine, subsystem, builtAt, imageBase, entryPoint, dotnet, pdbPath } = program;
  const { overlay, packers } = program;
  const facts: Fact[] = [
    { label: "Machine (processor)", value: machine },
    { label: "Subsystem (kind of window)", value: subsystem },
    ...(builtAt
      ? [{ label: "TimeDateStamp (build time it claims)", value: timeText(builtAt) }]
      : []),
    { label: "Image base", value: number(imageBase) },
    { label: "Entry point", value: number(entryPoint) },
    { label: ".NET", value: dotnet ? "Yes" : "No" },
    ...(pdbPath
      ? [{ label: "PDB path (debug file)", value: { text: pdbPath, code: true } as const }]
      : []),
    ...(packers.length > 0 ? [{ label: "Packer", value: packers.join(", ") }] : []),
    ...(overlay
      ? [
          {
            label: "Overlay (data after the program)",
            value: `${exactSize(overlay.size)} at ${hexNumber(overlay.offset)}, entropy ${overlay.entropy.toFixed(2)}`,
          },
        ]
      : []),
  ];
  return { id: "header", title: "Program header", blocks: [{ kind: "facts", facts }] };
}

const permissions = ({ executable, writable }: Program["sections"][number]) =>
  ["read", writable && "write", executable && "run"].filter(Boolean).join(", ");

const programParts = ({ sections }: Program): Section => ({
  id: "sections",
  title: "Sections",
  count: sections.length,
  blocks: [
    {
      kind: "text",
      text: "Entropy runs from 0 to 8. Compressed or scrambled data comes close to 8.",
    },
    table("Sections", sections, [
      ["Name", ({ name }) => named(name)],
      ["Entropy", ({ entropy }) => entropyCell(entropy)],
      ["Permissions", permissions],
      ["Virtual address", ({ virtualAddress }) => number(virtualAddress)],
      ["Virtual size", ({ virtualSize }) => number(virtualSize)],
      ["Raw offset", ({ rawOffset }) => number(rawOffset)],
      ["Raw size", ({ rawSize }) => number(rawSize)],
    ]),
  ],
});

function imports({ imports: libraries }: Program): Section {
  const functions = libraries.flatMap(({ library, delayed, functions: names }) =>
    names.map((name): ImportedFunction => ({ library, name, delayed })),
  );
  return {
    id: "imports",
    title: "Imports",
    count: functions.length,
    blocks: [
      table<ImportedFunction>(
        "Imports",
        functions,
        [
          ["Library", ({ library }) => named(library)],
          ["Function", ({ name }) => named(name)],
          ["Loaded", ({ delayed }) => (delayed ? "When first used" : "At the start")],
        ],
        {
          search: { label: "Search imports", text: ({ library, name }) => `${library} ${name}` },
        },
      ),
    ],
  };
}

const exports = ({ exports: names, exportsTruncated }: Program): Section => ({
  id: "exports",
  title: "Exports",
  count: names.length,
  blocks: [
    table("Exports", names, [["Function", named]], {
      ...(exportsTruncated && {
        note: `We keep the first ${wholeNumber(names.length)} exports. This file holds more.`,
      }),
      search: { label: "Search exports", text: (name) => name },
    }),
  ],
});

const resources = ({ resources: found }: Program): Section => ({
  id: "resources",
  title: "Resources",
  count: found.length,
  blocks: [
    table("Resources", found, [
      ["Kind", ({ kind }) => named(kind)],
      ["Name", ({ name }) => named(name)],
      [
        "Language",
        ({ language }) => named(`0x${language.toString(16).padStart(LANGUAGE_DIGITS, "0")}`),
      ],
      [
        "Offset",
        ({ offset, onlyInMemory }) => (onlyInMemory ? "Unpacked only in memory" : number(offset)),
      ],
      ["Size", ({ size }) => exactSize(size)],
    ]),
  ],
});

const isVersionNumber = (text: string) => /^[\d.,\s]+$/.test(text);

const versionDetails = ({ versionInfo, versionInfoTruncated }: Program): Section => ({
  id: "version",
  title: "Version details",
  blocks: [
    { kind: "text", text: "The maker fills these in and can write anything here." },
    {
      kind: "facts",
      facts: versionInfo.map(({ name, value }) => ({
        label: name,
        value: isVersionNumber(value) ? { text: value, exact: true } : value,
      })),
    },
    ...(versionInfoTruncated
      ? [
          {
            kind: "text" as const,
            text: `We keep the first ${wholeNumber(versionInfo.length)} entries. This file holds more.`,
          },
        ]
      : []),
  ],
});

const richHeader = ({ richHeader: entries }: Program): Section => ({
  id: "rich-header",
  title: "Rich header",
  count: entries.length,
  blocks: [
    { kind: "text", text: "Microsoft's build tools leave a list of themselves in this header." },
    table("Rich header", entries, [
      ["Tool", ({ tool }) => number(tool)],
      ["Build", ({ version }) => named(String(version))],
      ["Uses", ({ count }) => named(String(count))],
    ]),
  ],
});

const signatureWords: Record<Program["signature"]["status"], string> = {
  none: "None in the file",
  matches: "Matches the file",
  mismatch: "Doesn't match the file",
  unreadable: "There is one, but we couldn't read it",
};

function signature({ signature: { status, countersignedAt, certificates } }: Program): Section {
  return {
    id: "signature",
    title: "Signature",
    blocks: [
      {
        kind: "facts",
        facts: [
          { label: "Signature", value: signatureWords[status] },
          ...(countersignedAt ? [{ label: "Time stamp", value: timeText(countersignedAt) }] : []),
        ],
      },
      {
        kind: "text",
        text: "Windows keeps the signatures of its own files elsewhere, so those show up as unsigned here. We can't tell whether a certificate was stolen or withdrawn.",
      },
      table("Certificates", certificates, [
        ["Issued to", ({ subject }) => subject, "wide"],
        ["Issued by", ({ issuer }) => issuer, "wide"],
        ["Valid from", ({ validFrom = "" }) => timeText(validFrom)],
        ["Valid to", ({ validTo = "" }) => timeText(validTo)],
        ["Serial number", ({ serial }) => named(serial)],
        ["Thumbprint", ({ thumbprint }) => named(thumbprint)],
      ]),
    ],
  };
}

export const programSections = ({ pe }: Report): Section[] =>
  pe
    ? [
        header,
        programParts,
        signature,
        imports,
        exports,
        resources,
        versionDetails,
        richHeader,
      ].map((describe) => describe(pe))
    : [];
