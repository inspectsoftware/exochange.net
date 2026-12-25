const escapeIllegal = (text: string) =>
  text.replace(/%(?![0-9A-Fa-f]{2})|[^A-Za-z0-9\-._~:/?@!$&'()*+,;=%]/g, encodeURIComponent);

function escapeUri(uri: string): string {
  const [, server = "", path = "", fragment] =
    /^([^:/?#]+:\/\/[^/?#]*)?([^#]*)(?:#(.*))?$/s.exec(uri) ?? [];
  const suffix = fragment === undefined ? "" : `#${escapeIllegal(fragment)}`;
  return `${server.replace(/[^[\]]+/g, escapeIllegal)}${escapeIllegal(path)}${suffix}`;
}

const hasUnusualServer = (uri: string) => /^[^:/?#]+:\/\/[^/?#]*[@[\]]/.test(uri);

export function strictUri(value: string): string | undefined {
  if (!URL.canParse(value)) return undefined;
  const isStrict =
    /^[\x21-\x7e]+$/.test(value) && !hasUnusualServer(value) && escapeUri(value) === value;
  return isStrict ? value : escapeUri(new URL(value).href);
}
