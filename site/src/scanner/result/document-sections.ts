import type { Report } from "../../../../shared/report.ts";
import { exactSize, formatNames } from "./file-words.ts";
import type { Block, Code, Section } from "./section.ts";
import { table } from "./table.ts";

type Office = NonNullable<Report["office"]>;
type Embedded = Office["embedded"];

const applications: Record<Office["application"], string> = {
  word: "Word",
  excel: "Excel",
  powerpoint: "PowerPoint",
  unknown: "Unknown",
};

const linkKinds: Record<Office["links"][number]["kind"], string> = {
  template: "Template",
  object: "Object",
  other: "Link",
};

const yesOrNo = (value: boolean) => (value ? "Yes" : "No");

const embeddedTable = (files: Embedded): Block =>
  table("Files inside", files, [
    ["Name", ({ name }) => ({ text: name, name: true }), "wide"],
    ["Type", ({ format }) => formatNames[format]],
    ["Size", ({ size }) => exactSize(size)],
  ]);

const macroNote = ({ autoRun, calls }: Office["macros"][number]): string =>
  [
    autoRun.length > 0 && `Runs by itself: ${autoRun.join(", ")}.`,
    calls.length > 0 && `Calls: ${calls.join(", ")}.`,
  ]
    .filter(Boolean)
    .join(" ");

const macroCode = (macro: Office["macros"][number]): Code => ({
  title: macro.name,
  note: macroNote(macro),
  source: macro.source,
  truncated: macro.truncated,
});

export const officeSections = ({ office }: Report): Section[] =>
  office
    ? [
        {
          id: "document",
          title: "Document",
          blocks: [
            {
              kind: "facts",
              facts: [
                { label: "Made for", value: applications[office.application] },
                { label: "Locked with a password", value: yesOrNo(office.encrypted) },
              ],
            },
          ],
        },
        {
          id: "macros",
          title: "Macros",
          count: office.macros.length,
          blocks: [{ kind: "code", listings: office.macros.map(macroCode) }],
        },
        {
          id: "links",
          title: "Outside links",
          count: office.links.length,
          blocks: [
            table("Outside links", office.links, [
              ["Kind", ({ kind }) => linkKinds[kind]],
              ["Target", ({ target }) => ({ text: target, code: true }), "wide"],
              ["Found in", ({ origin }) => ({ text: origin, name: true })],
            ]),
          ],
        },
        {
          id: "dde",
          title: "DDE commands",
          count: office.dde.length,
          blocks: [
            table("DDE commands", office.dde, [
              ["Command", ({ command }) => ({ text: command, code: true }), "wide"],
              ["Found in", ({ origin }) => ({ text: origin, name: true })],
            ]),
          ],
        },
        {
          id: "embedded",
          title: "Files inside",
          count: office.embedded.length,
          blocks: [embeddedTable(office.embedded)],
        },
      ]
    : [];

export const pdfSections = ({ pdf }: Report): Section[] =>
  pdf
    ? [
        {
          id: "pdf",
          title: "PDF",
          blocks: [
            {
              kind: "facts",
              facts: [
                { label: "PDF version", value: { text: pdf.version, exact: true } },
                { label: "Objects", value: String(pdf.objects) },
                { label: "Escaped names (#xx)", value: String(pdf.hiddenNames) },
                { label: "Locked with a password", value: yesOrNo(pdf.encrypted) },
              ],
            },
          ],
        },
        {
          id: "actions",
          title: "Actions",
          count: pdf.actions.length,
          blocks: [
            table("Actions", pdf.actions, [
              ["Object", ({ object }) => ({ text: object, name: true, code: true })],
              ["Starts on", ({ trigger }) => ({ text: trigger, name: true, code: true })],
              ["Action", ({ action }) => ({ text: action, name: true, code: true })],
              ["Target", ({ target }) => ({ text: target, code: true }), "wide"],
            ]),
          ],
        },
        {
          id: "scripts",
          title: "Scripts",
          count: pdf.scripts.length,
          blocks: [
            {
              kind: "code",
              listings: pdf.scripts.map(({ object, source, truncated }) => ({
                title: `Object ${object}`,
                source,
                truncated,
              })),
            },
          ],
        },
        {
          id: "pdf-embedded",
          title: "Files inside",
          count: pdf.embedded.length,
          blocks: [embeddedTable(pdf.embedded)],
        },
      ]
    : [];

export const scriptSections = ({ script }: Report): Section[] =>
  script
    ? [
        {
          id: "layers",
          title: "Script layers",
          count: script.layers.length,
          blocks: [
            {
              kind: "facts",
              facts:
                script.techniques.length > 0
                  ? [{ label: "Tricks it uses", value: script.techniques.join(", ") }]
                  : [],
            },
            {
              kind: "code",
              listings: script.layers.map(({ method, text, truncated }, index) => ({
                title: `Layer ${index + 1}: ${method}`,
                source: text,
                truncated,
              })),
            },
          ],
        },
      ]
    : [];
