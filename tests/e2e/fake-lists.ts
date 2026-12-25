import type { LookupResponse } from "../../shared/contract.ts";
import type { ScanPage } from "./scan-page.ts";

const silent: LookupResponse = {
  yaraify: { status: "not-listed" },
  circl: { status: "not-listed" },
  bazaar: { status: "disabled" },
};

export async function answerLookups({ page }: ScanPage, changes: Partial<LookupResponse> = {}) {
  await page.route("**/api/lookup", (route) => route.fulfill({ json: { ...silent, ...changes } }));
  await page.route("**/api/count", (route) => route.fulfill({ status: 204 }));
}
