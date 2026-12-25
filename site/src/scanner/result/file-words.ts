import type { FileFormat } from "../../../../shared/report.ts";
import { wholeNumber } from "./screen-text.ts";

export const formatNames: Record<FileFormat, string> = {
  exe: "Windows program",
  dll: "Windows program library (DLL)",
  driver: "Windows driver",
  powershell: "PowerShell script",
  javascript: "JavaScript file",
  vbscript: "VBScript file",
  batch: "Windows batch script",
  ooxml: "Office document",
  ole: "Office document in the old format",
  rtf: "RTF document",
  pdf: "PDF document",
  zip: "ZIP archive",
  rar: "RAR archive",
  "seven-zip": "7z archive",
  cab: "CAB archive",
  iso: "Disc image (ISO)",
  msi: "Windows installer (MSI)",
  gzip: "GZIP archive",
  tar: "TAR archive",
  elf: "Linux program",
  "mach-o": "macOS program",
  shortcut: "Windows shortcut",
  image: "Picture",
  html: "Web page",
  text: "Text file",
  unknown: "Unknown type",
};

const UNITS = ["byte", "kilobyte", "megabyte", "gigabyte"] as const;
const STEP = 1024;

export function sizeText(bytes: number): string {
  if (bytes < STEP) return `${wholeNumber(bytes)} ${bytes === 1 ? "byte" : "bytes"}`;
  const power = Math.min(Math.floor(Math.log(bytes) / Math.log(STEP)), UNITS.length - 1);
  return new Intl.NumberFormat("en-US", {
    style: "unit",
    unit: UNITS[power] ?? "byte",
    maximumSignificantDigits: 3,
  }).format(bytes / STEP ** power);
}

export const exactSize = (bytes: number): string =>
  bytes < STEP ? sizeText(bytes) : `${sizeText(bytes)} (${wholeNumber(bytes)} bytes)`;

export const hexNumber = (value: number): string =>
  `${Number.isSafeInteger(value) ? "" : "about "}0x${value.toString(16)}`;

export const timeText = (iso: string): string =>
  iso.replace(/^(\d{4}-\d\d-\d\d)T(\d\d:\d\d:\d\d)(?:\.\d+)?Z$/, "$1 $2 UTC");
