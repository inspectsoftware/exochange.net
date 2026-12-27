import type { FamilyKind, GuideSlug } from "../../../shared/families.ts";
import type { FamilyPage } from "./schema.ts";

export const kindLabels: Record<
  FamilyKind,
  { effect: string; term: string; happened: string; short: string }
> = {
  stealer: {
    effect: "Steals passwords and accounts",
    term: "Password stealer",
    happened: "It took my passwords",
    short: "steals passwords",
  },
  "remote-access": {
    effect: "Gives someone else control of your computer",
    term: "Remote access trojan",
    happened: "Someone controls my computer",
    short: "takes control",
  },
  loader: {
    effect: "Brings in more malware",
    term: "Loader",
    happened: "More malware came after it",
    short: "lets others in",
  },
  ransomware: {
    effect: "Locks your files for ransom",
    term: "Ransomware",
    happened: "It locked my files",
    short: "locks files",
  },
};

export const situations: Record<GuideSlug, string> = {
  "password-stealer": "My passwords or accounts may be stolen",
  "remote-access": "Someone else may be controlling my computer",
  ransomware: "My files are locked and I'm asked to pay",
  "something-installed": "I opened something bad and don't know what it did",
};

export const sourceKinds: Record<FamilyPage["sources"][number]["kind"], string> = {
  vendor: "Company",
  government: "Government",
  attack: "MITRE ATT&CK",
  research: "Research",
  press: "Press",
};
