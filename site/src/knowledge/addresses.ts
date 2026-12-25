export const shortAddress = (site: URL | undefined, path: string): string =>
  `${site?.host ?? ""}${path}`;
