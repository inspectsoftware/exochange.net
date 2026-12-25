import * as z from "zod/mini";

const verdictLevels = ["malicious", "suspicious", "no-known-threats", "not-analyzed"] as const;
export const fileTypes = ["pe", "script", "office", "pdf", "archive", "other"] as const;

export type HashKind = "md5" | "sha1" | "sha256";
const hashKinds: ReadonlyMap<number, HashKind> = new Map([
  [32, "md5"],
  [40, "sha1"],
  [64, "sha256"],
]);
export const hashKindOf = (hash: string): HashKind | undefined => hashKinds.get(hash.length);

const hash = z.string().check(z.regex(/^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$/));

export const lookupRequest = z.strictObject({ hash });
export const countRequest = z.strictObject({
  verdict: z.enum(verdictLevels),
  type: z.enum(fileTypes),
});

export const LONGEST_LISTED_TEXT = 200;

const listedText = z.string().check(z.maxLength(LONGEST_LISTED_TEXT));
const unanswered = z.object({ status: z.enum(["not-listed", "unavailable", "disabled"]) });

const yaraifyAnswer = z.union([
  z.object({
    status: z.literal("listed"),
    clamav: z.array(listedText),
    rules: z.array(listedText),
  }),
  unanswered,
]);

const circlAnswer = z.union([
  z.object({
    status: z.literal("listed"),
    fileName: z.nullable(listedText),
    source: z.nullable(listedText),
    trust: z.nullable(z.number()),
  }),
  unanswered,
]);

export const lookupResponse = z.object({
  yaraify: yaraifyAnswer,
  circl: circlAnswer,
  bazaar: unanswered,
});

export type CountRequest = z.infer<typeof countRequest>;
export type YaraifyAnswer = z.infer<typeof yaraifyAnswer>;
export type CirclAnswer = z.infer<typeof circlAnswer>;
export type LookupResponse = z.infer<typeof lookupResponse>;
