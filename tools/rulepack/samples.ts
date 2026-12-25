import { familySlugs } from "../../shared/families.ts";
import type { Compile } from "./compiler.ts";
import type { PackInput } from "./pack.ts";
import { parseRules } from "./parser.ts";
import type { Source } from "./sources.ts";

export const mitLicence = `MIT License

Copyright (c) 2026 Example

Permission is hereby granted, free of charge, to any person obtaining a copy of this software.

The above notice shall be included in all copies or substantial portions of the Software.`;

export const bsdLicence = `Copyright (c) 2026, Example
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice.

2. Redistributions in binary form must reproduce the above copyright notice.`;

export const source: Source = {
  name: "Example rules",
  repository: "https://example.test/rules",
  commit: "a".repeat(40),
  digest: "0".repeat(64),
  licence: "MIT",
  licenceFile: "LICENSE",
  allowedBecause: "MIT allows it",
  include: ["yara/**/*.yar"],
  exclude: ["yara/skipped.yar"],
};

export const acceptAll: Compile = (files) => ({
  pack: Buffer.from(JSON.stringify(files)),
  rejected: [],
});

export const rejecting =
  (name: string): Compile =>
  (files) => ({
    pack: Buffer.from("pack"),
    rejected: files.flatMap(({ path, text }) =>
      parseRules(text)
        .rules.filter((rule) => rule.name === name)
        .map((rule) => ({ path, rule: rule.name, error: "bad rule" })),
    ),
  });

export const packInput = (rules: string, changes: Partial<PackInput> = {}): PackInput => ({
  sources: { example: source },
  files: {
    example: [
      { path: "LICENSE", text: mitLicence },
      { path: "yara/a file.yar", text: rules },
    ],
  },
  grades: {},
  familiesWithoutRules: Object.fromEntries(familySlugs.map((slug) => [slug, "no rule yet"])),
  exclusions: {},
  compile: acceptAll,
  ...changes,
});
