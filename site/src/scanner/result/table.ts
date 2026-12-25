import { cellText } from "./screen-text.ts";

export type Cell =
  string | { text: string; exact?: true; name?: true; code?: true; href?: string; share?: number };

type Rows = { total: number; page(start: number, length: number): Cell[][] };

export type Table = {
  kind: "table";
  caption: string;
  heads: { text: string; wide: boolean }[];
  total: number;
  note?: string;
  search?: string;
  filter?: { label: string; choices: string[] };
  find(query: string, choice: string): Rows;
  asText(query: string, choice: string): string;
};

type Column<Row> = [head: string, cell: (row: Row) => Cell, width?: "wide"];

type Extras<Row> = {
  note?: string;
  search?: { label: string; text: (row: Row) => string };
  filter?: { label: string; choices: Record<string, (row: Row) => boolean> };
};

const FORMULA_START = /^[=+\-@]/;

const copiedCell = (cell: Cell) =>
  cellText(cell, Number.POSITIVE_INFINITY).replace(FORMULA_START, "'$&");

const withLiveAddresses = (text: string) =>
  text
    .toLowerCase()
    .replaceAll("[.]", ".")
    .replaceAll("[:]", ":")
    .replaceAll("[@]", "@")
    .replace(/\bhxxp/g, "http");

export function table<Row>(
  caption: string,
  rows: readonly Row[],
  columns: Column<Row>[],
  { note, search, filter }: Extras<Row> = {},
): Table {
  function find(query: string, choice: string): Rows {
    const wanted = withLiveAddresses(query.trim());
    const chosen = filter?.choices[choice];
    const found =
      (wanted === "" || !search) && !chosen
        ? rows
        : rows.filter(
            (row) =>
              (chosen?.(row) ?? true) &&
              (wanted === "" || !search || withLiveAddresses(search.text(row)).includes(wanted)),
          );
    return {
      total: found.length,
      page: (start, length) =>
        found.slice(start, start + length).map((row) => columns.map(([, cell]) => cell(row))),
    };
  }

  return {
    kind: "table",
    caption,
    heads: columns.map(([text, , width]) => ({ text, wide: width === "wide" })),
    total: rows.length,
    ...(note !== undefined && { note }),
    ...(search && { search: search.label }),
    ...(filter && { filter: { label: filter.label, choices: Object.keys(filter.choices) } }),
    find,
    asText(query, choice) {
      const found = find(query, choice);
      const lines = found.page(0, found.total).map((row) => row.map(copiedCell));
      return [columns.map(([head]) => head), ...lines].map((line) => line.join("\t")).join("\n");
    },
  };
}
