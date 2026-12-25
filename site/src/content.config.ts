import { defineCollection } from "astro:content";
import { env } from "node:process";
import { glob } from "astro/loaders";
import { familyPage, guidePage, paper } from "./knowledge/schema.ts";

const { EXOCHANGE_CONTENT: content = "./src/content/" } = env;
const jsonIn = (folder: string) => glob({ pattern: "*.json", base: `${content}${folder}` });

export const collections = {
  families: defineCollection({ loader: jsonIn("families"), schema: familyPage }),
  guides: defineCollection({ loader: jsonIn("guides"), schema: guidePage }),
  papers: defineCollection({ loader: jsonIn("papers"), schema: paper }),
};
