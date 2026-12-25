import { type Report, report } from "../../../shared/report.ts";
import type { Problem } from "../verdict/index.ts";
import type { Hashes, WorkerMessage } from "./messages.ts";

export type EngineState = "not-needed" | "loading" | "ready" | "missing";

export type Scan = {
  fractionRead: number;
  hashesComplete: boolean;
  engine: EngineState;
  hashes?: Hashes;
  report?: Report;
  problem?: Problem;
};

export const newScan = (lookInside: boolean): Scan => ({
  fractionRead: 0,
  hashesComplete: false,
  engine: lookInside ? "loading" : "not-needed",
});

type News = Exclude<WorkerMessage, { kind: "failed" }>;

export function withNews(scan: Scan, news: News): Scan {
  switch (news.kind) {
    case "progress":
      return { ...scan, fractionRead: news.fraction };
    case "hashes":
      return { ...scan, fractionRead: 1, hashes: news.hashes, hashesComplete: news.complete };
    case "report":
      return { ...scan, report: report.parse(JSON.parse(news.json)) };
  }
}

export function stoppedBy(scan: Scan, problem: Problem): Scan {
  if (!scan.report) return { ...scan, problem };
  const ending = problem === "timed-out" ? "timed-out" : "failed";
  const { type, structure, rules, strings } = scan.report.stages;
  const end = (state: typeof type) => (state === "waiting" ? ending : state);
  const stages = {
    type: end(type),
    structure: end(structure),
    rules: end(rules),
    strings: end(strings),
  };
  return { ...scan, problem, report: { ...scan.report, stages } };
}
