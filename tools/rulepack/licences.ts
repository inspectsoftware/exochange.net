type Recognition = { wording: readonly RegExp[]; extraTerms?: RegExp; name: RegExp };

const recognisedBy = {
  "DRL-1.1": {
    wording: [/Detection Rule License \(DRL\) 1\.1/, /retain the following/i],
    name: /^(DRL[- ]1\.1|Dete[ct]+ion Rule License 1\.1\b.*|https:\/\/github\.com\/SigmaHQ\/Detection-Rule-License\b.*)$/i,
  },
  MIT: {
    wording: [
      /Permission is hereby granted, free of charge/,
      /copies or substantial portions of the Software/,
    ],
    name: /^MIT( License)?$/i,
  },
  "GPL-3.0": {
    wording: [/GNU GENERAL PUBLIC LICENSE Version 3, 29 June 2007/],
    name: /^(GPL-3\.0(-only|-or-later)?|https:\/\/github\.com\/kevoreilly\/CAPEv2\/blob\/master\/LICENSE)$/i,
  },
  "BSD-2-Clause": {
    wording: [
      /Redistribution and use in source and binary forms, with or without modification, are permitted/,
      /2\. Redistributions in binary form must reproduce/,
    ],
    extraTerms: /\b[3-9]\. |endorse or promote|Neither the name/i,
    name: /^(BSD[- ]2-Clause( License)?|See license at https:\/\/github\.com\/volexity\/threat-intel\/(blob\/main\/)?LICENSE\.txt)$/i,
  },
} as const satisfies Record<string, Recognition>;

export type LicenceId = keyof typeof recognisedBy;
export const licenceIds = Object.keys(recognisedBy) as LicenceId[];

const LICENCE_LINE = /^\W*licen[cs]e\s*[:=]\s*(.+?)\s*$/im;

const withoutCommentMarks = (comment: string) =>
  comment
    .replace(/^\s*(\/\/|\/\*+|\*+\/|\*)/gm, " ")
    .replace(/\*\/\s*$/, "")
    .replace(/\s+/g, " ");

export function isLicenceText(id: LicenceId, text: string): boolean {
  const { wording, extraTerms }: Recognition = recognisedBy[id];
  const plain = withoutCommentMarks(text);
  return wording.every((phrase) => phrase.test(plain)) && !extraTerms?.test(plain);
}

export const licenceNamed = (name: string): LicenceId | undefined =>
  licenceIds.find((id) => recognisedBy[id].name.test(name.trim()));

export function licenceOfNotice(notice: string): LicenceId | undefined {
  const quoted = licenceIds.find((id) => isLicenceText(id, notice));
  return quoted ?? licenceNamed(LICENCE_LINE.exec(notice)?.[1] ?? "");
}
