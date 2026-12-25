import { families } from "../../../shared/families.ts";
import type { FileFormat, Report } from "../../../shared/report.ts";
import { type Finding, familiesOf, type NamedRule } from "./findings.ts";
import type { SignalId } from "./signals.ts";
import { counted, joined, shown, shownHost, uncapitalized, unique } from "./words.ts";

type Explanation = { claim: string; detail: string };
type Explain = (finding: Finding, report: Report | undefined) => Explanation;

const PROGRAMS: ReadonlySet<FileFormat> = new Set<FileFormat>([
  "exe",
  "dll",
  "driver",
  "msi",
  "powershell",
  "javascript",
  "vbscript",
  "batch",
  "shortcut",
]);
const HIDDEN_DIRECTION = /\p{Bidi_Control}/u;

function targetOf(rules: readonly NamedRule[]): string {
  const [family, ...others] = familiesOf(rules);
  if (!family) return "written for known malware";
  return others.length > 0
    ? "for more than one family of malware"
    : `written for ${families[family].name}`;
}

const rulesFor = (rules: readonly NamedRule[]): string =>
  `${counted(Math.max(rules.length, 1), "rule")} ${targetOf(rules)}`;

function sourcesOf({ matches = [] }: Finding): string {
  const sources = unique(matches.map(({ source }) => shown(source)));
  return sources.length > 0 ? `From ${joined(sources)}. ` : "";
}

function whereMatched({ matches = [] }: Finding): string {
  const onlyInside = matches.length > 0 && matches.every(({ part }) => part !== undefined);
  return onlyInside ? "something inside this file" : "this file";
}

const explainMacro: Explain = (_finding, report) => {
  const [name] = report?.office?.macros.flatMap(({ autoRun }) => autoRun) ?? [];
  return {
    claim: `${name ? `A macro called ${shown(name)}` : "A macro in this document"} runs by itself and can start programs or save files.`,
    detail:
      "A macro is a small program inside a document. Most documents don't need one that does this.",
  };
};

const explainRemoteContent: Explain = (_finding, report) => {
  const links = report?.office?.links.filter(({ kind }) => kind !== "other") ?? [];
  const [remote] = links.flatMap(({ kind, target }) => {
    const host = shownHost(target);
    return host ? [{ kind, host }] : [];
  });
  if (!remote && (report?.office?.dde.length ?? 0) > 0) {
    return {
      claim: "It asks Office to run a command when you open it.",
      detail:
        "It uses DDE, an old way for Office files to get data from other programs. Attackers use it to start commands.",
    };
  }
  const loaded = (remote ?? links[0])?.kind === "template" ? "a template" : "content";
  const defanged = remote
    ? " We write addresses with [.] so that nobody opens them by accident."
    : "";
  return {
    claim: `It loads ${loaded} from ${remote?.host ?? "another place"} when you open it.`,
    detail: `Companies do this for letterheads. Attackers do it because they can change what arrives at any time.${defanged}`,
  };
};

const explainPdf: Explain = (_finding, report) => {
  const pdf = report?.pdf;
  const startsProgram = pdf?.actions.some(({ action }) => /launch/i.test(action)) ?? false;
  const holdsProgram = pdf?.embedded.some(({ format }) => PROGRAMS.has(format)) ?? false;
  const runsScript = (pdf?.scripts.length ?? 0) > 0;
  let claim = "It can start something by itself when you open it.";
  if (runsScript) claim = "It runs a script, a small program, when you open it.";
  if (holdsProgram) claim = "It carries a program inside it.";
  if (startsProgram) claim = "It tries to start a program when you open it.";
  return {
    claim,
    detail:
      "A PDF is made for reading. Some forms use scripts to add up numbers, but most PDFs need none of this.",
  };
};

const explainEmbeddedProgram: Explain = (_finding, report) => {
  const program = report?.office?.embedded.find(({ format }) => PROGRAMS.has(format));
  return {
    claim: `It carries a program${program ? ` called ${shown(program.name)}` : ""} inside it.`,
    detail:
      "Office files hold text, tables and slides, and hardly any need a program. Attackers put one in and ask you to double-click it.",
  };
};

const explainScript: Explain = (_finding, report) => {
  const layers = report?.script?.layers.length ?? 0;
  const downloads = report?.behaviours.some(({ id }) => id === "downloads-files") ?? false;
  if (layers === 0 && downloads) {
    return {
      claim: "It downloads something and runs it.",
      detail:
        "A script is a small program. What this one downloads can change at any time, so nobody can check it beforehand.",
    };
  }
  return {
    claim:
      layers > 0
        ? `It hides code under ${uncapitalized(counted(layers, "layer"))}, then unpacks and runs it.`
        : "It runs code that it first hides or downloads.",
    detail:
      "A script is a small program that people can normally read. Hiding its code keeps you and your antivirus from seeing what it does.",
  };
};

const explainDetection: Explain = ({ detections = [] }) => {
  const official = detections.filter(({ group }) => group === undefined);
  const [first, ...others] = official;
  if (!first) {
    const groups = unique(detections.flatMap(({ group }) => group ?? []));
    return {
      claim: `${joined(groups)} each have a third-party ClamAV signature that matches this exact file.`,
      detail:
        "ClamAV is a free antivirus, and these groups write their own detections for it. Those raise false alarms more often, so we count them only when two groups agree.",
    };
  }
  const more =
    others.length > 0
      ? ` and ${uncapitalized(counted(others.length, "more name", "more names"))}`
      : "";
  return {
    claim: `The ClamAV antivirus detects it as ${shown(first.name, 60)}${more}.`,
    detail:
      "ClamAV is a free antivirus. YARAify, a malware research list, ran it on an exact copy of this file.",
  };
};

export const explanations: Record<SignalId, Explain> = {
  "test-file": () => ({
    claim: "It is the EICAR test file, which antivirus makers agreed to detect.",
    detail: "Its 68 characters only show a short message. They do nothing harmful.",
  }),
  "listed-malware": () => ({
    claim: "MalwareBazaar, a public malware collection, lists this exact file.",
    detail: "Researchers add a file there after they have identified it as malware.",
  }),
  "rule-malicious": (finding) => ({
    claim: `${rulesFor(finding.rules ?? [])} matched ${whereMatched(finding)}.`,
    detail: `${sourcesOf(finding)}A rule describes patterns that researchers found in malware they took apart.`,
  }),
  "listed-rule": ({ rules = [] }) => ({
    claim: `YARAify says ${uncapitalized(rulesFor(rules))} matched this exact file.`,
    detail:
      "YARAify is a list where researchers test files against their rules. We count only rules that we have graded ourselves.",
  }),
  "rule-suspicious": (finding) => {
    const count = Math.max(finding.rules?.length ?? 0, 1);
    return {
      claim: `${counted(count, "rule")} that ${count === 1 ? "looks" : "look"} for suspicious files matched ${whereMatched(finding)}.`,
      detail: `${sourcesOf(finding)}Such rules describe tricks that malware uses. Harmless programs sometimes use them too.`,
    };
  },
  "antivirus-detection": explainDetection,
  "disguised-name": (_finding, report) => ({
    claim: HIDDEN_DIRECTION.test(report?.file.name ?? "")
      ? "A hidden character in its name makes it look like a different kind of file."
      : `It is a ${report?.file.kind === "script" ? "script, a small program," : "program,"} but its name makes it look like something else.`,
    detail:
      'Windows often hides the last part of a name, so "invoice.pdf.exe" can show up as "invoice.pdf". Check the whole name before you open a file.',
  }),
  "macro-autorun": explainMacro,
  "remote-content": explainRemoteContent,
  "pdf-active": explainPdf,
  "script-dropper": explainScript,
  "signature-mismatch": () => ({
    claim: "The signature in this file doesn't match its contents.",
    detail:
      "A signature shows who made a program. This file changed after it was signed, was damaged, or carries a signature copied from another file.",
  }),
  "embedded-program": explainEmbeddedProgram,
  packed: (_finding, report) => {
    const [packer] = report?.pe?.packers ?? [];
    return {
      claim: packer
        ? `It is compressed with ${shown(packer)}, which hides its code until it runs.`
        : "Part of it is compressed or scrambled, which hides its code until it runs.",
      detail:
        "Many honest programs do this to save space or protect their code. Malware does it to hide.",
    };
  },
  unsigned: () => ({
    claim: "It has no signature that shows who made it.",
    detail:
      "Many small, honest programs have none. Some Windows files keep theirs in a separate place that we can't see.",
  }),
  "code-injection": () => ({
    claim: "It can place code inside other running programs.",
    detail: "Malware does this to hide. Some security tools and game add-ons do it too.",
  }),
  "stored-secrets": () => ({
    claim: "It names places where browsers keep passwords or crypto wallets are stored.",
    detail:
      "Password-stealing malware looks there. Browsers, password managers and backup tools do too.",
  }),
  "analysis-evasion": () => ({
    claim: "It checks whether somebody is examining it.",
    detail: "Malware does this to stay hidden. Games and paid software do it to stop copying.",
  }),
  "published-software": () => ({
    claim: "It is on CIRCL's public list of known software.",
    detail: "That list holds hacking tools too, so this doesn't prove it is safe.",
  }),
};
