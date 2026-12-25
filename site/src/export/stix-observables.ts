import type { Indicator, Report } from "../../../shared/report.ts";
import { type IdProperties, observableId } from "./stix-id.ts";
import type { StixObject } from "./stix-objects.ts";
import { strictUri } from "./strict-uri.ts";

export type Observation = { object: StixObject; folder?: StixObject; pattern: string };

export type FoundValue = { indicator: Indicator; observation: Observation };

const IPV4 = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?!$)|$)){4}$/;
const EMAIL = /^[\w.+-]+@[A-Za-z0-9-]+\.[A-Za-z0-9.-]+$/;
const DOMAIN =
  /^(?=.{1,253}$)(?:[\p{L}\p{N}](?:[\p{L}\p{N}\p{M}-]{0,61}[\p{L}\p{N}\p{M}])?(?:\.(?!$)|$))+$/u;
const ABBREVIATED_HIVE_REJECTED_BY_OASIS_SCHEMA = /HK(?:LM|CC|CR|CU|U)|hk(?:lm|cc|cr|cu|u)/;

const hives: Record<string, string> = {
  HKLM: "HKEY_LOCAL_MACHINE",
  HKCU: "HKEY_CURRENT_USER",
  HKCR: "HKEY_CLASSES_ROOT",
  HKU: "HKEY_USERS",
  HKCC: "HKEY_CURRENT_CONFIG",
};

const quote = (value: string) => `'${value.replace(/[\\']/g, "\\$&")}'`;

const observable = async (type: string, properties: IdProperties): Promise<StixObject> => ({
  type,
  spec_version: "2.1",
  id: await observableId(type, properties),
  ...properties,
});

async function observeValue(
  type: string,
  property: string,
  value: string | undefined,
): Promise<Observation | undefined> {
  if (value === undefined) return undefined;
  const object = await observable(type, { [property]: value });
  return { object, pattern: `[${type}:${property} = ${quote(value)}]` };
}

async function observePath(path: string): Promise<Observation | undefined> {
  const [, parent = "", name = ""] = /^(.*[\\/])?([^\\/]*)$/s.exec(path) ?? [];
  const folderPath = parent.replace(/(?<=[^\\/:])[\\/]+$/, "");
  if (name === "") return observeValue("directory", "path", folderPath || undefined);
  if (folderPath === "") return observeValue("file", "name", name);
  const folder = await observable("directory", { path: folderPath });
  const object = await observable("file", { name, parent_directory_ref: folder.id });
  const inFolder = `file:parent_directory_ref.path = ${quote(folderPath)}`;
  return { object, folder, pattern: `[file:name = ${quote(name)} AND ${inFolder}]` };
}

function fullRegistryKey(key: string): string | undefined {
  const [, hive = "", rest = ""] = /^(HK[A-Z_]+):?((?:\\.*)?)$/is.exec(key) ?? [];
  const fullHive = hives[hive.toUpperCase()] ?? (/^HKEY_/i.test(hive) ? hive : undefined);
  const fullKey = fullHive && `${fullHive}${rest}`;
  return fullKey && !ABBREVIATED_HIVE_REJECTED_BY_OASIS_SCHEMA.test(fullKey) ? fullKey : undefined;
}

const canonicalIpv6 = (address: string) =>
  URL.canParse(`http://[${address}]`)
    ? new URL(`http://[${address}]`).hostname.slice(1, -1)
    : undefined;

async function observe({ kind, value }: Indicator): Promise<Observation | undefined> {
  switch (kind) {
    case "url":
      return observeValue("url", "value", strictUri(value));
    case "domain":
      return observeValue("domain-name", "value", DOMAIN.test(value) ? value : undefined);
    case "ipv4":
      return observeValue("ipv4-addr", "value", IPV4.test(value) ? value : undefined);
    case "ipv6":
      return observeValue("ipv6-addr", "value", canonicalIpv6(value));
    case "email":
      return observeValue("email-addr", "value", EMAIL.test(value) ? value : undefined);
    case "file-path":
      return observePath(value);
    case "registry-key":
      return observeValue("windows-registry-key", "key", fullRegistryKey(value));
    case "wallet":
      return undefined;
  }
}

export async function observeValues(
  indicators: Indicator[],
): Promise<{ foundValues: FoundValue[]; omitted: Indicator[] }> {
  const foundValues = new Map<string, FoundValue>();
  const omitted: Indicator[] = [];
  const observations = await Promise.all(indicators.map(observe));
  for (const [index, indicator] of indicators.entries()) {
    const observation = observations[index];
    if (observation) foundValues.set(observation.object.id, { indicator, observation });
    else omitted.push(indicator);
  }
  return { foundValues: [...foundValues.values()], omitted };
}

const isPath = ({ indicator }: FoundValue) => indicator.kind === "file-path";

export async function observeScannedFile(
  { file, hashes }: Pick<Report, "file" | "hashes">,
  foundValues: FoundValue[],
): Promise<Observation> {
  const contained = foundValues.filter((value) => !isPath(value));
  const ssdeep = /^[a-zA-Z0-9/+:.]{1,128}$/.exec(hashes.ssdeep ?? "")?.[0];
  const tlsh = /^(?:T1)?([a-fA-F0-9]{70})$/.exec(hashes.tlsh ?? "")?.[1];
  const name = file.name === "" ? {} : { name: file.name };
  return {
    object: {
      type: "file",
      spec_version: "2.1",
      id: await observableId("file", { hashes: { MD5: hashes.md5 }, ...name }),
      hashes: {
        MD5: hashes.md5,
        "SHA-1": hashes.sha1,
        "SHA-256": hashes.sha256,
        ...(ssdeep && { SSDEEP: ssdeep }),
        ...(tlsh && { TLSH: tlsh }),
      },
      size: file.size,
      ...name,
      ...(contained.length > 0 && {
        contains_refs: contained.map(({ observation }) => observation.object.id),
      }),
    },
    pattern: `[file:hashes.'SHA-256' = ${quote(hashes.sha256)}]`,
  };
}
