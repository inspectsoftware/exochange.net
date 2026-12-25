import * as z from "zod/mini";
import { familySlugs, guideSlugs } from "../../../shared/families.ts";

const day = z.string().check(z.regex(/^\d{4}-\d{2}-\d{2}$/));
const partialDate = z.string().check(z.regex(/^\d{4}(?:-\d{2}(?:-\d{2})?)?$/));
const sentence = z.string().check(z.minLength(12), z.maxLength(420));
const marksClose = (text: string) => text.split("`").length % 2 === 1;
const sentenceWithCode = sentence.check(z.refine(marksClose, "a ` is missing its partner"));
const link = z.string().check(z.regex(/^https:\/\/\S+$/));
const sourceIds = z.array(z.string()).check(z.minLength(1));
const claim = z.strictObject({ text: sentenceWithCode, sources: sourceIds });
const familyStatus = z.strictObject({
  short: z.string().check(z.minLength(3), z.maxLength(32)),
  text: sentence,
  sources: sourceIds,
});
const technique = z.string().check(z.regex(/^T\d{4}(?:\.\d{3})?$/));

const source = z.strictObject({
  id: z.string().check(z.regex(/^[a-z0-9-]+$/)),
  title: z.string().check(z.minLength(3)),
  publisher: z.string().check(z.minLength(2)),
  url: link,
  published: z.optional(partialDate),
  kind: z.enum(["vendor", "government", "attack", "research", "press"]),
});

const reviewState = {
  drafted: day,
  reviewed: z.nullable(day),
};

const citesOnlyItsSources = <Page extends { sources: { id: string }[] }>(
  claimsOf: (page: Page) => { sources: string[] }[],
) =>
  z.refine<Page>((page) => {
    const known = new Set(page.sources.map(({ id }) => id));
    return claimsOf(page).every(({ sources }) => sources.every((id) => known.has(id)));
  }, "a claim cites a source that isn't in sources");

const familyShape = z.strictObject({
  slug: z.enum(familySlugs),
  aliases: z.array(z.string()),
  oneLine: sentence,
  firstSeen: z.strictObject({ year: z.number(), sources: sourceIds }),
  status: familyStatus,
  whatItIs: z.array(claim).check(z.minLength(1), z.maxLength(3)),
  howItGetsIn: z.array(claim).check(z.minLength(2), z.maxLength(6)),
  whatItDoes: z.array(claim).check(z.minLength(2), z.maxLength(7)),
  researcher: z
    .array(
      z.strictObject({
        heading: z.string().check(z.minLength(3), z.maxLength(60)),
        claims: z.array(claim).check(z.minLength(1)),
      }),
    )
    .check(z.minLength(2)),
  techniques: z.array(
    z.strictObject({ id: technique, name: z.string(), use: sentence, sources: sourceIds }),
  ),
  papers: z.array(z.string()),
  sources: z.array(source).check(z.minLength(3)),
  ...reviewState,
});

export const familyPage = familyShape.check(
  citesOnlyItsSources<z.infer<typeof familyShape>>((page) => [
    page.firstSeen,
    page.status,
    ...page.whatItIs,
    ...page.howItGetsIn,
    ...page.whatItDoes,
    ...page.researcher.flatMap(({ claims }) => claims),
    ...page.techniques,
  ]),
  z.refine(
    (page) => page.sources.some(({ kind }) => kind !== "press"),
    "a family page needs a primary source",
  ),
);

const step = z.strictObject({
  text: sentence,
  why: z.optional(sentence),
  sources: z.array(z.string()),
});

const guideShape = z.strictObject({
  slug: z.enum(guideSlugs),
  title: z.string(),
  summary: sentence,
  now: z.array(step).check(z.minLength(2)),
  today: z.array(step).check(z.minLength(2)),
  later: z.array(step).check(z.minLength(1)),
  mistakes: z.array(sentence).check(z.minLength(2)),
  help: z
    .array(z.strictObject({ name: z.string(), what: sentence, url: link }))
    .check(z.minLength(2)),
  sources: z.array(source).check(z.minLength(3)),
  ...reviewState,
});

export const guidePage = guideShape.check(
  citesOnlyItsSources<z.infer<typeof guideShape>>((page) => [
    ...page.now,
    ...page.today,
    ...page.later,
  ]),
);

export const paper = z.strictObject({
  id: z.string().check(z.regex(/^[a-z0-9-]+$/)),
  title: z.string().check(z.minLength(3)),
  authors: z.array(z.string()).check(z.minLength(1)),
  publisher: z.string(),
  year: z.number().check(z.minimum(1949), z.maximum(2026)),
  url: link,
  topics: z.array(z.string()).check(z.minLength(1)),
  families: z.array(z.enum(familySlugs)),
  summary: sentence,
  language: z.optional(z.string()),
});

export type FamilyPage = z.infer<typeof familyPage>;
export type GuidePage = z.infer<typeof guidePage>;
export type Paper = z.infer<typeof paper>;
