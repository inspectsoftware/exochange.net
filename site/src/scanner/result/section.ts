import type { RuleMatch } from "../../../../shared/report.ts";
import type { Cell, Table } from "./table.ts";

export type Fact = { label: string; value: Cell; copy?: string };

export type Code = {
  title: string;
  note?: string;
  source: string;
  truncated: boolean;
};

export type Block =
  | Table
  | { kind: "code"; listings: readonly Code[] }
  | { kind: "facts"; facts: Fact[] }
  | { kind: "text"; text: string }
  | { kind: "copy"; choices: { label: string; text: () => string }[] }
  | { kind: "rules"; rules: readonly RuleMatch[] };

export type Section = { id: string; title: string; count?: number; blocks: Block[] };
