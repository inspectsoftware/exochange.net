import { visibleName } from "../scanner/file-name.ts";

const NUMBERS = ["No", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine"];
const list = new Intl.ListFormat("en-US", { type: "conjunction" });

export const unique = <Item>(items: Iterable<Item>): Item[] => [...new Set(items)];

export function groupBy<Key, Item>(
  items: Iterable<Item>,
  keyOf: (item: Item) => Key,
): Map<Key, Item[]> {
  const groups = new Map<Key, Item[]>();
  for (const item of items) {
    const key = keyOf(item);
    const group = groups.get(key);
    if (group) group.push(item);
    else groups.set(key, [item]);
  }
  return groups;
}

export const joined = (names: readonly string[]): string => list.format(names);

export const counted = (count: number, singular: string, plural = `${singular}s`): string =>
  `${NUMBERS[count] ?? count} ${count === 1 ? singular : plural}`;

export const uncapitalized = (text: string): string =>
  text.slice(0, 1).toLowerCase() + text.slice(1);

export function shown(untrusted: string, limit = 48): string {
  const visible = [...visibleName(untrusted.slice(0, limit * 2))];
  return visible.length > limit ? `${visible.slice(0, limit - 1).join("")}…` : visible.join("");
}

const WEB_ADDRESS = /(?:https?|ftp):[\\/]{2}.*/is;
const NETWORK_SHARE = /^(?:file:)?(?:[\\/]{2}|[\\/]{4,})([^\\/:|?.@][^\\/:|@]*)(?=[\\/@]|$)/i;

function addressIn(untrusted: string): string | undefined {
  const web = WEB_ADDRESS.exec(untrusted)?.[0];
  const share = NETWORK_SHARE.exec(untrusted.trim())?.[1];
  return web ?? (share && `https://${share}`);
}

export function shownHost(untrustedAddress: string, limit = 40): string | undefined {
  const address = addressIn(untrustedAddress);
  if (!address || !URL.canParse(address)) return undefined;
  const { hostname } = new URL(address);
  const end = hostname.length > limit ? hostname.slice(-limit).replace(/^[^.]*\./, "….") : hostname;
  return end.replaceAll(".", "[.]");
}
