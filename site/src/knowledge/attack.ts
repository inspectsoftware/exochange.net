export const techniqueUrl = (id: string): string =>
  `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;
