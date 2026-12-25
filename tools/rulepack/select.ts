import type { LicenceId } from "./licences.ts";
import type { Rule } from "./parser.ts";

export const dropReasons = {
  excluded: "left out by hand in rules/excluded.json",
  "licence-not-allowed": "its own licence isn't on the allowlist",
  "global-rule": "global rules would silence every other rule of the pack",
  "other-platform": "made for Linux, macOS, Android or another system",
  webshell: "made for web server scripts",
  appliance: "made for network devices, servers or firmware",
  "log-file": "made for log files",
  "memory-only": "made for process memory",
  hunting: "meant for hunting, too loose for a verdict",
  "low-score": "its author scores it under 60",
  "unsupported-module": "needs a module the engine doesn't have",
  "external-variable": "needs a variable the engine doesn't have",
  "duplicate-name": "another rule of the same source has this name",
  "missing-dependency": "needs a rule that isn't in the pack",
  "unused-helper": "a private rule that no rule of the pack needs",
} as const;

export type DropReason = keyof typeof dropReasons;
export type SourcedRule = Rule & {
  source: string;
  path: string;
  licence: LicenceId | undefined;
};
export type DroppedRule = { rule: SourcedRule; reason: DropReason };
export type Selection = { kept: SourcedRule[]; dropped: DroppedRule[] };

export const keyOf = ({ source, name }: { source: string; name: string }) => `${source}/${name}`;

export const metaValues = (rule: Rule, key: RegExp): string[] =>
  rule.meta.filter((entry) => key.test(entry.key)).map(({ value }) => String(value).trim());

const MINIMUM_SCORE = 60;
const supportedModules = new Set(["pe", "dotnet", "hash", "math", "string", "time", "lnk"]);

const wordSet = (list: string): ReadonlySet<string> => new Set(list.split(" "));
const platformWords = wordSet(
  "lnx linux elf macos osx macho dylib android andr apk ios freebsd solaris esxi sparc unix aix plist",
);
const webWords = wordSet("webshell webshells php jsp aspx asp cfm");
const applianceWords = wordSet(
  "cisco ivanti fortinet fortigate fortios fortimanager citrix netscaler paloalto sonicwall firmware router proftpd zimbra confluence exchange",
);
const logWords = wordSet("log logs logfile logfiles");
const memoryWords = wordSet("mem memory inmemory memdump");

const wordsOf = (text: string) =>
  `${text} ${text.replace(/([a-z])([A-Z])/g, "$1 $2")}`.toLowerCase().split(/[^a-z0-9]+/);
const mentions = (text: string, wanted: ReadonlySet<string>) =>
  wordsOf(text).some((word) => wanted.has(word));

const WINDOWS_MAGIC = /0x5a4d|0x4d5a|\bpe\.|\bdotnet\./i;
const OTHER_MAGIC = /0x464c457f|0x7f454c46|0x457f|0x7f45|0xfeedfac[ef]|0xc[ef]faedfe|0xbebafeca/i;
const NEGATED_GROUP = /\bnot\s*\((?:[^()]|\([^()]*\))*\)/gi;
const NEGATED_MAGIC = /!=\s*0x(?:5a4d|4d5a)|\bnot\s+u?int\w+\s*\([^)]*\)\s*==\s*0x\w+/gi;

const requiresWindowsProgram = ({ condition }: Rule) =>
  WINDOWS_MAGIC.test(condition.replace(NEGATED_GROUP, "").replace(NEGATED_MAGIC, ""));

const describedAs = (rule: Rule, pattern: RegExp) =>
  metaValues(rule, /^(description|category|disclaimer|comment)$/i).some((text) =>
    pattern.test(text),
  );

const isForOtherPlatform = (rule: SourcedRule) =>
  OTHER_MAGIC.test(rule.condition) ||
  mentions(rule.name, platformWords) ||
  mentions(rule.path, platformWords) ||
  (describedAs(rule, /\b(linux|macos|mac os|osx|android|ios|unix)\b/i) &&
    !describedAs(rule, /\bwindows\b/i));

const isWebshell = (rule: SourcedRule) =>
  mentions(rule.name, webWords) ||
  mentions(rule.path, webWords) ||
  describedAs(rule, /\bweb ?shells?\b|\.(php|jsp|aspx?)\b/i);

const nonProgramTests: [DropReason, (rule: SourcedRule) => boolean][] = [
  ["other-platform", isForOtherPlatform],
  ["webshell", isWebshell],
  [
    "appliance",
    (rule) => mentions(rule.name, applianceWords) || mentions(rule.path, applianceWords),
  ],
  [
    "log-file",
    (rule) =>
      mentions(rule.name, logWords) || describedAs(rule, /\b(in|a) log ?(files?|lines?)\b/i),
  ],
  [
    "memory-only",
    (rule) =>
      mentions(rule.name, memoryWords) || describedAs(rule, /\bfound in memory\b|\bin-memory\.?$/i),
  ],
];

const generalTests: [DropReason, (rule: SourcedRule) => boolean][] = [
  ["licence-not-allowed", (rule) => rule.licence === undefined],
  ["global-rule", (rule) => rule.global],
  ["other-platform", (rule) => rule.modules.some((name) => ["elf", "macho", "dex"].includes(name))],
  ["hunting", (rule) => /hunting/i.test(rule.name) || describedAs(rule, /\bhunting\b/i)],
  ["low-score", (rule) => metaValues(rule, /^score$/).some((v) => Number(v) < MINIMUM_SCORE)],
  ["unsupported-module", (rule) => rule.modules.some((name) => !supportedModules.has(name))],
];

const outOfScope = (rule: SourcedRule): DropReason | undefined =>
  [...generalTests, ...(requiresWindowsProgram(rule) ? [] : nonProgramTests)].find(([, applies]) =>
    applies(rule),
  )?.[0];

const names = (reference: string, rule: SourcedRule) =>
  reference.endsWith("*") ? rule.name.startsWith(reference.slice(0, -1)) : rule.name === reference;

const isDefinedIn = (rules: SourcedRule[]) => {
  const keys = new Set(rules.map(keyOf));
  return ({ source }: SourcedRule, reference: string) =>
    reference.endsWith("*")
      ? rules.some((rule) => rule.source === source && names(reference, rule))
      : keys.has(keyOf({ source, name: reference }));
};

function withoutBrokenReferences(rules: SourcedRule[]): Selection {
  const dropped: DroppedRule[] = [];
  let kept = rules;
  for (;;) {
    const isKept = isDefinedIn(kept);
    const references = kept.flatMap(({ source, references: used }) =>
      used.map((reference) => ({ source, reference })),
    );
    const lost = kept.flatMap((rule): DroppedRule[] => {
      if (!rule.references.every((reference) => isKept(rule, reference))) {
        return [{ rule, reason: "missing-dependency" }];
      }
      const isNeeded = references.some(
        ({ source, reference }) => source === rule.source && names(reference, rule),
      );
      return rule.private && !isNeeded ? [{ rule, reason: "unused-helper" }] : [];
    });
    if (lost.length === 0) return { kept, dropped };
    dropped.push(...lost);
    const lostRules = new Set(lost.map(({ rule }) => rule));
    kept = kept.filter((rule) => !lostRules.has(rule));
  }
}

export function selectRules(rules: SourcedRule[], excluded: ReadonlySet<string>): Selection {
  const isKnown = isDefinedIn(rules);
  const seen = new Set<string>();
  const kept: SourcedRule[] = [];
  const dropped: DroppedRule[] = [];
  const reasonToDrop = (rule: SourcedRule): DropReason | undefined => {
    if (excluded.has(keyOf(rule))) return "excluded";
    const reason = outOfScope(rule);
    if (reason) return reason;
    if (!rule.references.every((name) => isKnown(rule, name))) return "external-variable";
    return seen.has(keyOf(rule)) ? "duplicate-name" : undefined;
  };
  for (const rule of rules) {
    const reason = reasonToDrop(rule);
    if (reason) {
      dropped.push({ rule, reason });
    } else {
      seen.add(keyOf(rule));
      kept.push(rule);
    }
  }
  const connected = withoutBrokenReferences(kept);
  return { kept: connected.kept, dropped: [...dropped, ...connected.dropped] };
}
