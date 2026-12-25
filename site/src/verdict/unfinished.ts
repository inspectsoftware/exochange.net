import type { Report } from "../../../shared/report.ts";
import type { LookupOutcome } from "../scanner/api.ts";
import type { Problem } from "../scanner/scan-problem.ts";
import { unfinishedStages } from "./stages.ts";

type Gap = Report["gaps"][number];
type SpecialGap =
  | "locked-archive"
  | "archive"
  | "installer"
  | "rich-text"
  | "shortcut"
  | "web-page"
  | "file-inside"
  | "part-failed";
type FingerprintGap = "not-looked-up" | "not-listed" | "no-answer";

export type Cause = { summary: string; steps: string[]; caution?: string };
type Attempt = {
  report?: Report | undefined;
  hash?: string | undefined;
  lookup: LookupOutcome;
  problem?: Problem | undefined;
};

const PASSWORD_WARNING =
  "Be extra careful if the password came in the same message as the file. Criminals do that so that scanners can't look inside.";
const UNPACK = "Unpack it and scan what's inside, without opening it.";
const USE_YOUR_ANTIVIRUS =
  "Let the antivirus on your computer check it: right-click the file and choose the scan option.";

export const problems: Record<Problem, Cause> = {
  empty: {
    summary: "This file is empty, so there is nothing to check.",
    steps: ["Download or copy the file again, then check it once more."],
  },
  "too-large": {
    summary: "This file is over 2 GB, the most we can check.",
    steps: [
      USE_YOUR_ANTIVIRUS,
      "If it is an archive, such as a ZIP file, unpack it and scan what's inside, without opening it.",
    ],
  },
  unreadable: {
    summary: "We couldn't read this file. Try again.",
    steps: ["Close other programs that use the file, then check it once more."],
  },
  unsupported: {
    summary: "This browser can't run our scanner, so we couldn't look inside this file.",
    steps: [
      "Open this page in an up-to-date Chrome, Edge, Firefox or Safari and check the file there.",
      "If you know the file's fingerprint, you can paste it on our start page instead.",
    ],
  },
  "still-loading": {
    summary: "The scanner is still loading. Try again in a moment.",
    steps: [
      "Keep this page open, so that the loading goes on, and check the file once more.",
      "If that doesn't help, check your connection.",
    ],
  },
  "timed-out": {
    summary: "Checking this file took more than a minute, so we stopped.",
    steps: ["Close other tabs and programs or use a faster computer, then check it once more."],
  },
  failed: {
    summary: "Our scanner crashed on this file before it finished.",
    steps: ["Reload this page and check the file once more."],
  },
  "engine-not-loaded": {
    summary: "Part of our scanner didn't load, so we couldn't look inside this file.",
    steps: ["Check your connection, reload this page and check the file once more."],
  },
  "too-big-to-look-inside": {
    summary: "This file is too big for us to look inside, so we have only its fingerprint.",
    steps: [
      "If you are on a phone, try a computer first, because it can check bigger files.",
      USE_YOUR_ANTIVIRUS,
    ],
  },
};

export const gaps: Record<Gap | SpecialGap, Cause> = {
  encrypted: {
    summary: "This file is locked with a password, so we can't look inside.",
    steps: ["Ask the sender, by phone or in person, for a copy that isn't locked with a password."],
    caution: PASSWORD_WARNING,
  },
  "locked-archive": {
    summary:
      "This is an archive, a file that holds other files, and it is locked with a password, so we can't look inside.",
    steps: [UNPACK],
    caution: PASSWORD_WARNING,
  },
  archive: {
    summary: "This is an archive, a file that holds other files, and we can't look inside it.",
    steps: [UNPACK],
  },
  installer: {
    summary: "This is an installer that holds other files, and we can't look inside it.",
    steps: [
      UNPACK,
      "Use an unpacking program for that. A double-click starts the installation instead.",
    ],
  },
  "rich-text": {
    summary: "This is an RTF document, a type we can't look inside yet.",
    steps: [],
    caution: "Be careful with it: attackers have used RTF documents to break into Office.",
  },
  shortcut: {
    summary:
      "This is a Windows shortcut, a small file that opens something else, and we can't look inside it yet.",
    steps: [],
    caution:
      "Be careful with it: attackers hide commands in shortcuts. A document or picture that somebody sends you is never a shortcut.",
  },
  "web-page": {
    summary: "This is a web page saved as a file, a type we can't look inside yet.",
    steps: [],
    caution:
      "Be careful with it: attackers send web pages as files to show a false sign-in form or to bring malware in. Don't type a password into it.",
  },
  "file-inside": {
    summary: "This document holds another file or a sheet that we can't look inside yet.",
    steps: ["Ask the sender, by phone or in person, what is inside the document and why."],
    caution: "Don't open anything inside the document: attackers hide malware there.",
  },
  unsupported: {
    summary: "We can't look inside this type of file yet.",
    steps: [],
  },
  "unpacking-stopped": {
    summary:
      "This file holds far more than we can check, or is too tangled to read, so we stopped.",
    steps: [],
    caution: "Be careful with it: some files are built this way to block scanners.",
  },
  damaged: {
    summary: "This file is damaged or incomplete, so we couldn't read all of it.",
    steps: ["Download or copy it again, then check it once more."],
  },
  "part-failed": {
    summary: "Part of the check didn't finish, so we can't give you an answer.",
    steps: ["Reload this page and check the file once more."],
  },
};

const CHECK_THE_FILE = "If you have the file, check the file itself here, without opening it.";

export const fingerprintGaps: Record<FingerprintGap, Cause> = {
  "not-looked-up": {
    summary: "We couldn't look up this fingerprint.",
    steps: ["Try again in a few minutes.", CHECK_THE_FILE],
  },
  "not-listed": {
    summary: "This fingerprint isn't on our lists, but new malware isn't on any list yet.",
    steps: [CHECK_THE_FILE],
  },
  "no-answer": {
    summary: "A list knows this file, but we have only its fingerprint, so we can't look inside.",
    steps: [CHECK_THE_FILE],
  },
};

function fingerprintGap(lookup: LookupOutcome): FingerprintGap {
  if (typeof lookup === "string") return "not-looked-up";
  const { yaraify, circl } = lookup;
  if (yaraify.status === "listed" || circl.status === "listed") return "no-answer";
  return yaraify.status === "not-listed" ? "not-listed" : "not-looked-up";
}

function gapIn({ file, gaps: found, stages }: Report): Gap | SpecialGap | "timed-out" | undefined {
  const archive = file.kind === "archive";
  if (found.includes("encrypted")) return archive ? "locked-archive" : "encrypted";
  if (file.format === "msi") return "installer";
  if (archive) return "archive";
  if (file.format === "rtf") return "rich-text";
  if (file.format === "shortcut") return "shortcut";
  if (file.format === "html") return "web-page";
  const isDocument = file.kind === "office" || file.kind === "pdf";
  if (isDocument && found.includes("unsupported")) return "file-inside";
  if (found.includes("unsupported") || file.kind === "other") return "unsupported";
  if (found.includes("unpacking-stopped")) return "unpacking-stopped";
  if (found.includes("damaged")) return "damaged";
  if (Object.values(stages).includes("timed-out")) return "timed-out";
  return unfinishedStages(stages).length === 0 ? undefined : "part-failed";
}

export function causeOf({ report, hash, lookup, problem }: Attempt): Cause | undefined {
  if (problem) return problems[problem];
  if (report) {
    const gap = gapIn(report);
    if (gap === "timed-out") return problems[gap];
    return gap && gaps[gap];
  }
  return hash === undefined ? problems.unreadable : fingerprintGaps[fingerprintGap(lookup)];
}
