type ThirdPartyName = { name: string; group: string };

type AntivirusNames = {
  official: string[];
  agreeing: ThirdPartyName[];
  alone: string[];
  unwanted: string[];
};

const THIRD_PARTY = /\.UNOFFICIAL$/i;
const YARA_FORMAT = /^YARA\./i;
const UNWANTED = /^(?:PUA|Heuristics)\./;
const NOT_ABOUT_MALWARE = /\.(?:PUA|Heuristics|Spam|Junk)\b/i;

const groupsByPrefix: [prefix: string, group: string][] = [
  ["{", "Linux Malware Detect"],
  ["securiteinfo.", "SecuriteInfo"],
  ["sanesecurity.", "Sanesecurity"],
  ["winnow.", "winnow"],
  ["porcupine.", "Porcupine"],
  ["miscreantpunch.", "MiscreantPunch"],
  ["ditekshen.", "ditekSHen"],
  ["ditekshen_", "ditekSHen"],
  ["cod3nym_", "cod3nym"],
];

function groupBehind(name: string): string | undefined {
  const written = name.replace(YARA_FORMAT, "").toLowerCase();
  return groupsByPrefix.find(([prefix]) => written.startsWith(prefix))?.[1];
}

export function sortAntivirusNames(names: readonly string[]): AntivirusNames {
  const thirdParty = names.filter((name) => THIRD_PARTY.test(name));
  const own = names.filter((name) => !THIRD_PARTY.test(name));
  const attributed = thirdParty.flatMap((name) => {
    const group = NOT_ABOUT_MALWARE.test(name) ? undefined : groupBehind(name);
    return group ? [{ name, group }] : [];
  });
  const agreeing = new Set(attributed.map(({ group }) => group)).size >= 2 ? attributed : [];
  const counted = new Set(agreeing.map(({ name }) => name));
  return {
    official: own.filter((name) => !UNWANTED.test(name)),
    agreeing,
    alone: thirdParty.filter((name) => !counted.has(name)),
    unwanted: own.filter((name) => UNWANTED.test(name)),
  };
}
