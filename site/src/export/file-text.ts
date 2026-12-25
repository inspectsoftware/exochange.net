const escapeCodeUnits = (text: string) =>
  Array.from(
    { length: text.length },
    (_, index) => String.raw`\u${text.charCodeAt(index).toString(16).padStart(4, "0")}`,
  ).join("");

export const toFileText = (content: object): string =>
  `${JSON.stringify(content, null, 2).replace(/[\x7f-\x9f\p{Cf}\p{Zl}\p{Zp}]/gu, escapeCodeUnits)}\n`;
