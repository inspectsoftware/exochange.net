import { defangText } from "../../export/defang.ts";
import { visibleName, visibleText } from "../file-name.ts";
import type { Cell } from "./table.ts";

const LONGEST_SHOWN = 1_000;
const LONGEST_LINE = 500;
export const LONGEST_NAME = 120;
const whole = new Intl.NumberFormat("en-US");

export const wholeNumber = (value: number): string => whole.format(value);

export function exactText(untrusted: string, limit = LONGEST_SHOWN): string {
  return shorten(untrusted, limit, visibleName);
}

export function screenText(untrusted: string, limit = LONGEST_SHOWN): string {
  return shorten(untrusted, limit, (text) => visibleText(defangText(text)));
}

const HOLDS_ADDRESS = /:\/\/|(?<!\d)\d{1,3}(?:\.\d{1,3}){3}(?!\d)/;

export const nameText = (untrusted: string, limit = LONGEST_SHOWN): string =>
  HOLDS_ADDRESS.test(untrusted) ? screenText(untrusted, limit) : exactText(untrusted, limit);

export function cellText(cell: Cell, limit = LONGEST_SHOWN): string {
  if (typeof cell === "string") return screenText(cell, limit);
  if (cell.name) return nameText(cell.text, limit);
  return cell.exact ? exactText(cell.text, limit) : screenText(cell.text, limit);
}

export const screenCode = (untrustedLine: string): string =>
  shorten(untrustedLine, LONGEST_LINE, (line) =>
    defangText(line).split("\t").map(visibleText).join("\t"),
  );

function shorten(untrusted: string, limit: number, show: (text: string) => string): string {
  const hidden = untrusted.length - limit;
  if (hidden <= 0) return show(untrusted);
  return `${show(untrusted.slice(0, limit))}… (${wholeNumber(hidden)} more characters)`;
}
