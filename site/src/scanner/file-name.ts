const PART_OF_A_WORD_OR_EMOJI = String.raw`(?![\p{ASCII}\p{Script=Latin}])[\p{L}\p{M}\p{Extended_Pictographic}\p{Emoji_Modifier}\uFE0F]`;

const NEEDED_TO_READ = [
  String.raw`(?<=${PART_OF_A_WORD_OR_EMOJI})[\u200C\u200D](?=${PART_OF_A_WORD_OR_EMOJI})`,
  String.raw`(?<=\p{Extended_Pictographic})[\uFE0E\uFE0F]`,
  String.raw`(?<=[0-9#*])\uFE0F(?=\u20E3)`,
  String.raw`(?<=\p{Script=Han})[\uFE00-\uFE02\u{E0100}-\u{E01EF}]`,
  String.raw`(?<=\p{Script=Mongolian})[\u180B-\u180D\u180F]`,
].join("|");

const HIDDEN = String.raw`[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\u2800]`;
const NEEDED_OR_HIDDEN = new RegExp(`(?<needed>${NEEDED_TO_READ})|${HIDDEN}`, "gu");
const LONG_GAP = /[\p{Zs}\u115F\u1160\u2800\u3164\uFFA0]{8,}/gu;

const codePoint = (character: string) =>
  `U+${(character.codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, "0")}`;

export const visibleText = (text: string): string =>
  text.replace(NEEDED_OR_HIDDEN, (character, needed?: string) =>
    needed === undefined ? `[${codePoint(character)}]` : character,
  );

export const visibleName = (name: string): string =>
  visibleText(name.replace(LONG_GAP, (gap) => `[${gap.length} blank characters]`));
