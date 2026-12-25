import type { APIRoute } from "astro";
import { families, guides, papers } from "../knowledge/library.ts";
import { byFamily, byTopic } from "../knowledge/paper-index.ts";

type Reviewed = { slug: string; drafted: string; reviewed: string | null };
type Entry = { path: string; changed?: string };

const pagesUnder = (folder: string, pages: Reviewed[]): Entry[] =>
  pages.map(({ slug, drafted, reviewed }) => ({
    path: `${folder}${slug}/`,
    changed: reviewed ?? drafted,
  }));

const entries: Entry[] = [
  { path: "/" },
  { path: "/families/" },
  ...pagesUnder("/families/", families),
  { path: "/guides/" },
  ...pagesUnder("/guides/", guides),
  { path: "/papers/" },
  ...byTopic(papers).map(({ slug }) => ({ path: `/papers/topic/${slug}/` })),
  ...byFamily(papers).map(({ slug }) => ({ path: `/papers/family/${slug}/` })),
  { path: "/how-it-works/" },
  { path: "/privacy/" },
  { path: "/disputes/" },
  { path: "/credits/" },
];

export const GET: APIRoute = ({ site }) => {
  const urls = entries.map(({ path, changed }) => {
    const lastChange = changed ? `<lastmod>${changed}</lastmod>` : "";
    return `<url><loc>${new URL(path, site)}</loc>${lastChange}</url>`;
  });
  return new Response(
    [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
      ...urls,
      "</urlset>",
      "",
    ].join("\n"),
    { headers: { "content-type": "application/xml" } },
  );
};
