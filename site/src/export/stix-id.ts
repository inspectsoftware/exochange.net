export type IdProperties = { [property: string]: string | IdProperties };

const OBSERVABLE_NAMESPACE = "00abedb4-aa42-466c-9c01-fed23315a9b7";

const bytesOf = (uuid: string) =>
  (uuid.match(/[0-9a-f]{2}/g) ?? []).map((byte) => Number.parseInt(byte, 16));

function canonicalJson(value: string | IdProperties): string {
  if (typeof value === "string") return JSON.stringify(value);
  const members = Object.entries(value)
    .toSorted(([first], [second]) => (first < second ? -1 : 1))
    .map(([property, member]) => `${JSON.stringify(property)}:${canonicalJson(member)}`);
  return `{${members.join(",")}}`;
}

export async function observableId(type: string, properties: IdProperties): Promise<string> {
  const name = new TextEncoder().encode(canonicalJson(properties));
  const seed = Uint8Array.from([...bytesOf(OBSERVABLE_NAMESPACE), ...name]);
  const digest = new DataView(await crypto.subtle.digest("SHA-1", seed), 0, 16);
  digest.setUint8(6, (digest.getUint8(6) & 0x0f) | 0x50);
  digest.setUint8(8, (digest.getUint8(8) & 0x3f) | 0x80);
  const hex = Array.from({ length: 16 }, (_, index) =>
    digest.getUint8(index).toString(16).padStart(2, "0"),
  ).join("");
  return `${type}--${hex.replace(/^(.{8})(.{4})(.{4})(.{4})/, "$1-$2-$3-$4-")}`;
}
