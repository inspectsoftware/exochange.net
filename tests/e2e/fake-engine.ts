import type { Report } from "../../shared/report.ts";
import type { EngineModule } from "../../site/src/engine/interface.ts";
import { buildReport, fileOf, ruleMatch, scenarios } from "../reports.ts";

const orders = {
  ...scenarios,
  archive: () => buildReport({ file: fileOf("zip", "files.zip"), gaps: ["unsupported"] }),
  manyRules: () =>
    buildReport({
      rules: Array.from({ length: 120 }, (_, index) =>
        ruleMatch({ name: `Example_${index}`, grade: "ungraded" }),
      ),
    }),
};

export type Order = keyof typeof orders;

const isOrder = (text: string): text is Order => Object.hasOwn(orders, text);

const beforeRules = (report: Report): Report => ({
  ...report,
  stages: { type: "done", structure: "done", rules: "waiting", strings: "waiting" },
  signals: [],
  rules: [],
  strings: { total: 0, kept: [] },
  indicators: [],
});

function never(): never {
  for (;;);
}

export class Engine implements InstanceType<EngineModule["Engine"]> {
  analyze(
    name: string,
    bytes: Uint8Array,
    hashesJson: string,
    onStage: (reportJson: string) => void,
  ): string {
    const [order = "", second = ""] = new TextDecoder().decode(bytes).split(" ");
    if (order === "nonsense") return JSON.stringify({ schema: 1 });
    const wanted = [order, second].find(isOrder) ?? "packedProgram";
    const scenario = orders[wanted]();
    const report: Report = {
      ...scenario,
      file: { ...scenario.file, name, size: bytes.length },
      hashes: { ...scenario.hashes, ...JSON.parse(hashesJson) },
    };
    onStage(JSON.stringify(beforeRules(report)));
    if (order === "hang") never();
    if (order === "crash") throw new Error("the engine crashed");
    return JSON.stringify(report);
  }
}

export default async function start(): Promise<void> {}
