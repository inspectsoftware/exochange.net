import * as z from "zod/mini";

const ruleSource = z.object({
  id: z.string(),
  name: z.string(),
  url: z.string().check(z.regex(/^https:\/\/\S+$/)),
  licence: z.string(),
  rules: z.number(),
  authors: z.array(z.string()),
});

export type RuleSource = z.infer<typeof ruleSource>;

export const parseCredits = (json: unknown): RuleSource[] => z.array(ruleSource).parse(json);

const generated = import.meta.glob("../engine/generated/credits.json", {
  eager: true,
  import: "default",
});
const texts = import.meta.glob("../../public/licences/*", { query: "?raw" });

export const ruleSources = parseCredits(Object.values(generated)[0] ?? []);

export const licenceTexts = Object.keys(texts).map((path) => ({
  name: path.slice(path.lastIndexOf("/") + 1),
  url: path.replace("../../public", ""),
}));
