import { posix } from "node:path";
import { z } from "zod";
import { licenceIds } from "./licences.ts";

const text = z.string().trim().min(1);

const sourceSchema = z.strictObject({
  name: text,
  repository: z.url({ protocol: /^https$/ }),
  commit: z.string().regex(/^[0-9a-f]{40}$/),
  digest: z.string().regex(/^[0-9a-f]{64}$/),
  licence: z.enum(licenceIds),
  licenceFile: text,
  allowedBecause: text,
  include: z.array(text).min(1),
  exclude: z.array(text),
  defaultAuthor: text.optional(),
  authorsByFile: z.record(text, text).optional(),
});

export type Source = z.infer<typeof sourceSchema>;
export type Sources = Record<string, Source>;

export const parseSources = (json: string): Sources =>
  z.record(z.string().regex(/^[a-z][a-z0-9-]*$/), sourceSchema).parse(JSON.parse(json));

export const isRuleFile = ({ include, exclude }: Source, path: string): boolean =>
  include.some((pattern) => posix.matchesGlob(path, pattern)) &&
  !exclude.some((pattern) => posix.matchesGlob(path, pattern));

export const isWantedFile = (source: Source, path: string): boolean =>
  path === source.licenceFile || isRuleFile(source, path);
