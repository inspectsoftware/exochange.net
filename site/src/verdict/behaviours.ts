import type { BehaviourId, Report } from "../../../shared/report.ts";
import { type Proofs, proofIn } from "./findings.ts";
import { groupBy } from "./words.ts";

export type Technique = { id: string; name: string };
export type BehaviourText = { title: string; meaning: string; technique: Technique };
export type Behaviour = BehaviourText & { id: BehaviourId; proof: Proofs };

export const behaviourTexts: Record<BehaviourId, BehaviourText> = {
  "injects-code": {
    title: "Can place code inside other programs",
    meaning:
      "It uses the Windows functions that put code into another running program, so the work seems to come from there.",
    technique: { id: "T1055", name: "Process Injection" },
  },
  "logs-keystrokes": {
    title: "Can record what you type",
    meaning: "It uses the Windows functions that read key presses, which includes passwords.",
    technique: { id: "T1056.001", name: "Keylogging" },
  },
  "captures-screen": {
    title: "Can take pictures of your screen",
    meaning: "It uses the Windows functions that copy what your screen shows.",
    technique: { id: "T1113", name: "Screen Capture" },
  },
  "reads-clipboard": {
    title: "Can read what you copy",
    meaning:
      "It uses the Windows functions that read copied text, such as a password or a payment address.",
    technique: { id: "T1115", name: "Clipboard Data" },
  },
  "reads-browser-passwords": {
    title: "Knows where browsers keep passwords",
    meaning: "It names the files where browsers store saved passwords and sign-ins.",
    technique: { id: "T1555.003", name: "Credentials from Web Browsers" },
  },
  "reads-wallets": {
    title: "Knows where crypto wallets are stored",
    meaning: "It names the files or browser add-ons that hold crypto wallets.",
    technique: { id: "T1657", name: "Financial Theft" },
  },
  "detects-debugger": {
    title: "Checks whether somebody is examining it",
    meaning:
      "It looks for a debugger, a tool that researchers use to watch a program step by step.",
    technique: { id: "T1622", name: "Debugger Evasion" },
  },
  "detects-virtual-machine": {
    title: "Checks for a test computer",
    meaning:
      "It looks for signs of a virtual machine, a computer simulated in software where researchers open risky files.",
    technique: { id: "T1497.001", name: "System Checks" },
  },
  "starts-with-windows": {
    title: "Can start together with Windows",
    meaning: "It names the places where Windows lists the programs that start when you sign in.",
    technique: { id: "T1547.001", name: "Registry Run Keys / Startup Folder" },
  },
  "creates-task": {
    title: "Can schedule itself",
    meaning: "It can create a scheduled task, which Windows then runs at set times.",
    technique: { id: "T1053.005", name: "Scheduled Task" },
  },
  "creates-service": {
    title: "Can run in the background",
    meaning: "It can create a Windows service, a program that runs without a window.",
    technique: { id: "T1543.003", name: "Windows Service" },
  },
  "downloads-files": {
    title: "Can download files",
    meaning: "It can fetch more files from the internet. Updaters and installers do this too.",
    technique: { id: "T1105", name: "Ingress Tool Transfer" },
  },
  "talks-over-http": {
    title: "Can contact websites",
    meaning: "It can send and receive data the way a browser does. Most modern programs do.",
    technique: { id: "T1071.001", name: "Web Protocols" },
  },
  "runs-commands": {
    title: "Can run commands",
    meaning: "It can start other programs or commands on the computer.",
    technique: { id: "T1059", name: "Command and Scripting Interpreter" },
  },
  "deletes-backups": {
    title: "Can delete Windows backups",
    meaning:
      "It contains commands that remove the copies Windows keeps for restoring files. Ransomware does this before it locks files.",
    technique: { id: "T1490", name: "Inhibit System Recovery" },
  },
  "disables-security": {
    title: "Can turn off protection",
    meaning: "It contains commands or settings that switch off antivirus or other protection.",
    technique: { id: "T1685", name: "Disable or Modify Tools" },
  },
  "changes-privileges": {
    title: "Can give itself more rights",
    meaning:
      "It uses the Windows functions that change what a program may do. System tools do this too.",
    technique: { id: "T1134", name: "Access Token Manipulation" },
  },
  "hides-code": {
    title: "Hides part of its code",
    meaning: "Some of its code is scrambled or packed, so that it can't be read directly.",
    technique: { id: "T1027", name: "Obfuscated Files or Information" },
  },
  "runs-macro": {
    title: "Runs a macro by itself",
    meaning: "It has a macro, a small program inside a document, that starts without asking.",
    technique: { id: "T1059.005", name: "Visual Basic" },
  },
  "loads-remote-template": {
    title: "Loads a template from elsewhere",
    meaning:
      "It fetches part of the document from another place when you open it, which can bring in a macro.",
    technique: { id: "T1221", name: "Template Injection" },
  },
  "uses-dde": {
    title: "Asks Office to run a command",
    meaning: "It uses DDE, an old way for Office files to get data from other programs.",
    technique: { id: "T1559.002", name: "Dynamic Data Exchange" },
  },
  "runs-pdf-script": {
    title: "Runs a script inside the PDF",
    meaning: "It holds JavaScript, small programs that a PDF reader can run.",
    technique: { id: "T1059.007", name: "JavaScript" },
  },
};

export function behavioursIn(report: Report): Behaviour[] {
  const prove = proofIn(report);
  return [...groupBy(report.behaviours, ({ id }) => id)].map(([id, reported]) => ({
    id,
    ...behaviourTexts[id],
    proof: prove(reported.flatMap(({ evidence }) => evidence)),
  }));
}
