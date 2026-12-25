const VALID_DAYS = 180;

export function securityTxt(contact: string, builtOn: Date): string {
  const expires = new Date(builtOn);
  expires.setUTCDate(expires.getUTCDate() + VALID_DAYS);
  return [
    `Contact: mailto:${contact}`,
    `Expires: ${expires.toISOString()}`,
    "Preferred-Languages: en",
    "Canonical: https://exochange.net/.well-known/security.txt",
    "Policy: https://exochange.net/disputes/",
    "",
  ].join("\n");
}
