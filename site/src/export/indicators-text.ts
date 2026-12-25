import type { Indicator, Report } from "../../../shared/report.ts";
import { visibleText } from "../scanner/file-name.ts";
import { defang } from "./defang.ts";

const kindOrder: Record<Indicator["kind"], number> = {
  url: 0,
  domain: 1,
  ipv4: 2,
  ipv6: 3,
  email: 4,
  "file-path": 5,
  "registry-key": 6,
  wallet: 7,
};

export function indicatorsAsText(
  report: Pick<Report, "indicators">,
  form: "defanged" | "live" = "defanged",
): string {
  const lines = report.indicators
    .toSorted((first, second) => kindOrder[first.kind] - kindOrder[second.kind])
    .map(({ kind, value }) => visibleText(form === "live" ? value : defang(value, kind)));
  return [...new Set(lines)].join("\n");
}
