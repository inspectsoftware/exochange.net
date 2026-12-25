export function isSafeTarget(href: string, ownOrigin: string): boolean {
  if (!URL.canParse(href, ownOrigin)) return false;
  const { protocol, origin, username, password } = new URL(href, ownOrigin);
  if (username !== "" || password !== "") return false;
  if (origin === ownOrigin) return href.startsWith("/") || protocol === "https:";
  return protocol === "https:" && href.startsWith("https://");
}
