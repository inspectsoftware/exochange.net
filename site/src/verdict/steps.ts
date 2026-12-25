import { type FamilyKind, type GuideSlug, guideFor } from "../../../shared/families.ts";
import type { VerdictLevel } from "./judge.ts";
import type { SignalId } from "./signals.ts";
import type { Cause } from "./unfinished.ts";

export type StepTime = "to-check" | "not-opened" | "opened";
export type Step = { when: StepTime; text: string; guide?: GuideSlug; onPhone?: true };

type Situation = {
  level: VerdictLevel;
  harmlessTest: boolean;
  disputed: boolean;
  kinds: FamilyKind[];
  fired: ReadonlySet<SignalId>;
  cause: Cause | undefined;
};

export const stepHeadings: Record<StepTime, string> = {
  "to-check": "To get an answer",
  "not-opened": "If you haven't opened it",
  opened: "If you already opened it",
};

const DISCONNECT =
  "Take that computer off the internet: turn off Wi-Fi or pull out the network cable.";
const WORK_COMPUTER =
  "Is it a work or school computer? Tell the IT team before you do anything else.";
const CHANGE_PASSWORDS =
  "On another device, change your email password first. Then change your bank password and every other one you used on that computer.";
const ANTIVIRUS_SCAN = "Run a full scan with the antivirus on that computer.";
const WARN_THE_SENDER =
  "If somebody you know sent it, tell them by phone or in person. Someone else may be using their account.";

const guideNames: Record<GuideSlug, string> = {
  "password-stealer": "our guide for stolen passwords",
  "remote-access": "our guide for when someone else may control your computer",
  ransomware: "our guide for locked files",
  "something-installed": "our guide for when you don't know what a file did",
};

const afterOpening: Record<FamilyKind | "unknown", string[]> = {
  stealer: [
    DISCONNECT,
    CHANGE_PASSWORDS,
    "Sign out of your accounts on all devices, because a thief can stay signed in after you change a password.",
  ],
  "remote-access": [
    DISCONNECT,
    "Don't use that computer for email, banking or anything private, because somebody may be watching.",
    CHANGE_PASSWORDS,
  ],
  loader: [
    DISCONNECT,
    "Run a full scan with the antivirus on that computer, because this kind of malware often brings in more.",
    CHANGE_PASSWORDS,
  ],
  ransomware: [
    DISCONNECT,
    "Unplug external drives too, so that your backups stay out of reach.",
    "Keep the locked files and don't rush to pay. Free tools can unlock some of them.",
  ],
  unknown: [DISCONNECT, ANTIVIRUS_SCAN, CHANGE_PASSWORDS],
};

const asksToEnableContent: SignalId[] = ["macro-autorun", "remote-content"];

export function guideOf({ level, harmlessTest, kinds }: Situation): GuideSlug | undefined {
  if (harmlessTest || level === "no-known-threats") return undefined;
  const [kind, ...others] = kinds;
  return kind && others.length === 0 ? guideFor(kind) : "something-installed";
}

function textsFor(situation: Situation): Record<"not-opened" | "opened", string[]> {
  const { level, harmlessTest, disputed, kinds, fired, cause } = situation;
  if (harmlessTest) {
    return {
      "not-opened": [
        "Nothing here can hurt your computer. You can delete the file when you no longer need it.",
      ],
      opened: ["You don't need to do anything. If your antivirus reacted, it works as it should."],
    };
  }
  if (level === "malicious") {
    const [kind, ...others] = kinds;
    return {
      "not-opened": [
        "Don't open it. Delete the file and the message it came in, then empty the recycle bin.",
        WARN_THE_SENDER,
      ],
      opened: afterOpening[kind && others.length === 0 ? kind : "unknown"],
    };
  }
  if (disputed) {
    return {
      "not-opened": [
        "Don't open it yet. Get the program again from its maker's own website and check that copy.",
      ],
      opened: [ANTIVIRUS_SCAN],
    };
  }
  if (level === "suspicious") {
    return {
      "not-opened": [
        ...(cause?.caution ? [cause.caution] : []),
        "Don't open it unless you expected it and know who made it.",
        "If somebody sent it, ask them by phone or in person whether they really did.",
        ...(asksToEnableContent.some((signal) => fired.has(signal))
          ? ["If the document asks you to enable content or editing, say no."]
          : []),
      ],
      opened: [
        ANTIVIRUS_SCAN,
        "Until the scan is done, don't use that computer for banking or anything with a password.",
      ],
    };
  }
  if (level === "not-analyzed") {
    return {
      "not-opened": [
        ...(cause?.caution ? [cause.caution] : []),
        "Don't open it if you didn't expect it or don't know who made it.",
      ],
      opened: [ANTIVIRUS_SCAN],
    };
  }
  return {
    "not-opened": [
      "Open it only if you expected it and know who made it.",
      "Keep your antivirus on, because new malware can get past us.",
    ],
    opened: [],
  };
}

function withGuide(situation: Situation, opened: Step[]): Step[] {
  const guide = guideOf(situation);
  if (!guide) return opened;
  if (situation.level === "malicious") {
    return [
      { when: "opened", text: WORK_COMPUTER },
      { when: "opened", text: `Open ${guideNames[guide]} on your phone`, guide, onPhone: true },
      ...opened,
    ];
  }
  const text = `If the scan finds something or the computer acts strangely, follow ${guideNames[guide]}.`;
  return [...opened, { when: "opened", text, guide }];
}

export function stepsFor(situation: Situation): Step[] {
  const texts = textsFor(situation);
  const at = (when: StepTime, lines: string[]): Step[] => lines.map((text) => ({ when, text }));
  return [
    ...at("to-check", situation.level === "not-analyzed" ? (situation.cause?.steps ?? []) : []),
    ...at("not-opened", texts["not-opened"]),
    ...withGuide(situation, at("opened", texts.opened)),
  ];
}
