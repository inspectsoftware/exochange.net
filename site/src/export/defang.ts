import type { Indicator } from "../../../shared/report.ts";
import { hostEndings, hostEndingsAlsoUsedInCode } from "./host-endings.ts";

const DOT_CHARACTERS = ".\u3002\uff0e\uff61";
const DOT = String.raw`(?:\.|\[\.\])`;
const WORD = String.raw`\p{L}\p{N}\p{M}_\-`;
const HOST = `[${WORD}]+(?:${DOT}[${WORD}]+)+`;
const AUTHORITY_CHARACTER = String.raw`[^\s"'\x60<>\\\/?#,;(){}|]`;
const OCTET = String.raw`(?:25[0-5]|2[0-4]\d|[01]?\d?\d)`;

const ADDRESS = new RegExp(
  [
    String.raw`(?<authority>(?<=:\/\/|:\\\/\\\/|[a-z0-9+.\-]{2}:\\\\)${AUTHORITY_CHARACTER}*(?![${DOT_CHARACTERS}])${AUTHORITY_CHARACTER})`,
    String.raw`(?<ipv6>(?<![\p{L}\p{N}_:.])[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,8}(?:(?<=:\d{1,3})(?:\.\d{1,3}){3})?(?![\p{L}\p{N}_:]|[${WORD}]*${DOT}[${WORD}]|[${WORD}.%+]*(?:@|\[@\])))`,
    String.raw`(?<mail>(?<![${WORD}.%+])[${WORD}.%+]+(?:@|\[@\])${HOST})`,
    String.raw`(?<server>(?<=(?:^|[\s"'\x60=(<>,;|+&]|\[:\])(?:\/\/|\\\\|\\\\\\\\))${HOST})`,
    String.raw`(?<segment>(?<=[\\\/])${HOST})`,
    `(?<host>(?<![${WORD}])${HOST})`,
  ].join("|"),
  "giu",
);

const IPV4 = new RegExp(
  String.raw`(?<![A-Za-z\p{N}.]|\[\.\])${OCTET}(?:${DOT}${OCTET}){3}(?![A-Za-z\p{N}]|${DOT}[\p{L}\p{N}])`,
  "gu",
);

const breakSchemes = (text: string) =>
  text.replace(/(?:htt|\bft)(?=ps?:[\\/])/gi, (start) =>
    start.replaceAll("t", "x").replaceAll("T", "X"),
  );

const bracketing = (characters: string) => {
  const found = new RegExp(`\\[[${characters}]\\]|[${characters}]`, "g");
  return (text: string) =>
    text.replace(found, (match) => (match.length === 1 ? `[${match}]` : match));
};

const bracketDots = bracketing(DOT_CHARACTERS);
const bracketDotsAndAt = bracketing(`${DOT_CHARACTERS}@`);
const bracketDotsAndColons = bracketing(`${DOT_CHARACTERS}:`);

const bracketServer = (server: string) =>
  bracketDotsAndAt(server.replace(/\[(?:[0-9a-f:.]|\[[:.]\]){2,45}\]/gi, bracketDotsAndColons));

function bracketMail(address: string): string {
  const at = address.lastIndexOf("@");
  const start = address.slice(at - 1, at + 2) === "[@]" ? at - 1 : Math.max(at, 0);
  return address.slice(0, start) + bracketDotsAndAt(address.slice(start));
}

const isIpv6 = (text: string) => /\d/.test(text) && URL.canParse(`http://[${text}]`);

const bracketIpv4Inside = (text: string) => text.replace(IPV4, bracketDots);

function isHost(host: string, following: string): boolean {
  const ending = host.split(new RegExp(DOT, "u")).at(-1) ?? "";
  const lowercaseEnding = ending.toLowerCase();
  if (/^www[.[]/i.test(host) || lowercaseEnding.startsWith("xn--")) return true;
  const isRareInCode = hostEndings.has(lowercaseEnding);
  if (!isRareInCode && !hostEndingsAlsoUsedInCode.has(lowercaseEnding)) return false;
  const isMemberName = /^\p{Lu}/u.test(ending) && /\p{Ll}/u.test(host);
  return isRareInCode && !isMemberName
    ? !following.startsWith("(")
    : /^(?:[/?]|:\d)/.test(following);
}

function defangAddress(groups: Record<string, string | undefined>, following: string): string {
  const { authority, ipv6, mail, server, segment = "", host } = groups;
  if (authority !== undefined) return bracketServer(authority);
  if (ipv6 !== undefined) {
    return isIpv6(ipv6) ? bracketDotsAndColons(ipv6) : bracketIpv4Inside(ipv6);
  }
  if (mail !== undefined) {
    return /\p{L}[^@]*$/u.test(mail) ? bracketMail(mail) : bracketIpv4Inside(mail);
  }
  if (server !== undefined) return bracketDots(server);
  if (host === undefined) return bracketIpv4Inside(segment);
  return isHost(host, following) ? bracketDots(host) : bracketIpv4Inside(host);
}

export function defangText(text: string): string {
  const source = breakSchemes(text);
  let defanged = "";
  let end = 0;
  for (const match of source.matchAll(ADDRESS)) {
    const start = match.index;
    const following = source.slice(start + match[0].length, start + match[0].length + 2);
    defanged += source.slice(end, start) + defangAddress(match.groups ?? {}, following);
    end = start + match[0].length;
  }
  return defanged + source.slice(end);
}

function defangUrl(url: string): string {
  const server = /^(?![^\\/?#]*:[\\/])[^\\/?#]*/.exec(url)?.[0] ?? "";
  return bracketServer(server) + defangText(url.slice(server.length));
}

const defangPath = (path: string) =>
  path.includes("://")
    ? defangText(path)
    : path.replace(/^\\\\(?=[^\\]*[^\\.?])[^\\]+/, bracketServer);

export function defang(value: string, kind: Indicator["kind"]): string {
  switch (kind) {
    case "url":
      return defangUrl(value);
    case "domain":
    case "ipv4":
      return bracketDots(value);
    case "ipv6":
      return bracketDotsAndColons(value);
    case "email":
      return bracketMail(value);
    case "file-path":
    case "registry-key":
      return defangPath(value);
    case "wallet":
      return value;
  }
}
