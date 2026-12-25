import { handle } from "./handler.ts";
import type { Upstreams } from "./upstream.ts";

type Env = Upstreams & {
  COUNTS: D1Database;
  VISITOR_LIMIT: RateLimit;
  SITE_LIMIT: RateLimit;
};

const ADD_COUNT = `INSERT INTO daily_counts (day, verdict, type, total) VALUES (?, ?, ?, 1)
ON CONFLICT (day, verdict, type) DO UPDATE SET total = total + 1`;

export default {
  fetch: (request, env) =>
    handle(request, {
      upstreams: env,
      fetcher: (url, init) => fetch(url, init),
      visitorLimit: env.VISITOR_LIMIT,
      siteLimit: env.SITE_LIMIT,
      addCount: async (day, { verdict, type }) => {
        await env.COUNTS.prepare(ADD_COUNT).bind(day, verdict, type).run();
      },
      now: () => new Date(),
    }),
} satisfies ExportedHandler<Env>;
