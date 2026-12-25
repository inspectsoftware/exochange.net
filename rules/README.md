# Rules

exochange matches files against YARA rules that other people wrote. This folder says which rules, from which commit, and how much each one counts. The rule text itself is never committed: `pnpm rules` fetches it into `rules/cache/` and compiles it with the browser engine, which it builds first when it is missing. After a change to the engine, run `pnpm engine`: it builds the engine and then the rules. Both end by loading the rules in the engine, and only then write the `manifest.json` that the site needs.

| File            | What it holds                                                                                                                                |
| --------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| `sources.json`  | Each source with its commit, digest, licence, files and the reason we may use it                                                             |
| `grades.json`   | What a match means: `malicious` (names one family for certain), `suspicious`, or not listed (shown to researchers, no effect on the verdict) |
| `families.json` | Launch families no allowed source covers, with the reason                                                                                    |
| `excluded.json` | Rules left out by hand, with the reason                                                                                                      |

The build writes `rules.bin`, `catalog.json` and `credits.json` to `site/src/engine/generated/`, the licence texts to `site/public/licences/`, and every dropped or rejected rule with its reason to `rules/cache/summary.json`.

## Update a source

1. Read what changed upstream since our commit, the licence file first.
2. Put the new commit in `sources.json` and run the build. It stops and prints the new digest.
3. Check that the digest belongs to the change you read, put it in `sources.json` and build again.
4. The build stops when a graded rule is gone or a rule has no author. Fix `grades.json`, or add the author to `authorsByFile`.
5. Read new rules that name a launch family and grade them.

## Licences

Allowed are DRL 1.1, MIT, BSD 2-Clause and GPL 3.0. A rule that names another licence, in its metadata or in the comment above it, is dropped even when its source is allowed. A new licence needs a change in `tools/rulepack/licences.ts`.

## Grades

- `malicious` needs a family and a condition only that family meets: its own strings or its own code, not one common word.
- A `malicious` match only decides in a program or a script. In any other file, such as a text that quotes the strings of a family, the engine counts it as `suspicious`.
- `suspicious` is for looser rules about a family, and for precise rules about other malware and attack tools.
- Every rule with a family was read before it was graded. The `suspicious` rules without a family were picked by source, name and shape of the condition and then tried on clean files, not read one by one.
- A similar name isn't the same family. Gootkit isn't Gootloader, Cyclops Blink isn't Clop, and AgentRacoon isn't Raccoon.
- DCRat names two programs. Here it means the AsyncRAT relative by qwqdanchun, as in ATT&CK S9017. Rules about Dark Crystal RAT carry no family.
- A rule that hits clean software loses its grade. So does one that any short piece of common code satisfies, such as the start values of SHA-1, and one that only checks version numbers and years.

## Known misses

These rules lost their grade under the last point above. They still show up for researchers, but a file that only they recognise gets no warning: `cape/SparkRAT`, `cape/HijackLoaderStub`, `cape/Lumma`, `sekoia/infostealer_win_lumma_strings_sept23`, `cape/BumbleBee`, `cape/BumbleBeeLoader`, `cape/Emotet`, `cape/QakBot4`, `cape/EternalRomance`, `ditekshen/INDICATOR_TOOL_WEDGECUT`, `ditekshen/INDICATOR_TOOL_UAC_NSISUAC`, `ditekshen/MALWARE_Win_Vidar`, `signature-base/MAL_Emotet_JS_Dropper_Oct19_1` and `signature-base/MAL_ZIP_SocGholish_Mar21_1`. No other graded rule covers HijackLoader or WEDGECUT. Closing that gap takes a narrower rule from an allowed source, tried on clean files first. For SparkRAT that is `sekoia/backdoor_mul_sparkrat`. It only looks at files over 4 MB, so a smaller build still gets no warning.

## Sources we looked at and don't use

Synacktiv, cod3nym, dr4k0nia and Volexity have allowed licences, but no rule for a launch family.
