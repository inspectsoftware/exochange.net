# exochange

A free website that tells you whether a file is malware and why, without uploading the file. Researchers get the evidence behind every answer.

**Status:** the scanner, 25 family pages, four recovery guides and the paper index are built and run on [exochange.net](https://exochange.net), hidden from search engines. A person still has to review the pages, and the detection rate on real malware isn't measured yet. [docs/results.md](docs/results.md) holds what we measured.

## How it works

1. The browser reads the file and runs our engine on it: YARA rules plus readers for Windows programs, scripts, Office files and PDFs.
2. Only the file's SHA-256 goes to our server, which asks YARAify and CIRCL whether they know it. With Offline check on, nothing about the file is sent.
3. One function turns both results into one of four verdicts, with a reason and proof for each point.

## Run it

Needs Node 24, pnpm, Rust 1.100 with the `wasm32-unknown-unknown` target, and wasm-bindgen 0.2.130. On Windows, keep the folder path short.

```powershell
pnpm install
```

```powershell
pnpm engine
```

The first engine build takes about ten minutes. It also downloads the YARA rules into `rules/cache/`, and some antivirus programs flag such files.

```powershell
pnpm exec wrangler d1 migrations apply exochange-counts --local
```

```powershell
pnpm dev
```

The page is then at http://localhost:8787. Lookups in YARAify need an abuse.ch key in `.dev.vars` as `ABUSECH_AUTH_KEY`. Without one, the result says that list wasn't checked.

To work on pages without Rust, set `EXOCHANGE_WITHOUT_ENGINE=1` and skip `pnpm engine`. The scanner then gives only a fingerprint and a lookup.

## Check it

```powershell
pnpm exec playwright install chromium webkit
```

```powershell
pnpm check
```

```powershell
cargo test --locked --workspace
```

This scans a folder of clean files. It fails on any false "Malicious", when more than 2% come out as "Suspicious", or when fewer than 2,000 files get an answer:

```powershell
pnpm corpus "C:\Program Files"
```

This measures how much real malware the scanner catches. It downloads live malware from MalwareBazaar, so it only starts on Linux. Use a rented server that you delete afterwards, never your own computer. The server needs Node, pnpm, Rust, the `7z` command, an abuse.ch key in `ABUSECH_AUTH_KEY` and a copy of `site/src/engine/generated`:

```bash
pnpm malware-test /root/samples
```

This checks that the browser engine and the command-line scanner give the same report for every file:

```powershell
pnpm compare "C:\Program Files"
```

## Other commands

| Command              | What it does                                                                                                                                                         |
| -------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `pnpm rules`         | Builds the rule pack again after a change in `rules/`. See [rules/README.md](rules/README.md)                                                                        |
| `pnpm licence-texts` | Rewrites the licence texts of all shipped software. `pnpm engine` does it too. Run it after a change to a browser package                                            |
| `pnpm release`       | Runs all checks, keeps the files of the two releases before, and publishes the site. Needs a Cloudflare login and a quiet computer, because one check measures speed |

`EXOCHANGE_RELEASE=1` makes the build stop while a page still speaks of the time before launch.

## Layout

| Folder       | What it holds                                                                                      |
| ------------ | -------------------------------------------------------------------------------------------------- |
| `crates/`    | The engine in Rust: `engine`, `documents`, `scripts`, `report`, and `exoscan` for the command line |
| `rules/`     | Which YARA rules we use and how much each one counts. The rule text itself is never committed      |
| `tools/`     | Engine build, rule pack, clean-file run, licence texts, release step                               |
| `site/`      | Pages, scanner interface, verdicts and exports (Astro, Svelte)                                     |
| `api/`       | Hash lookup and daily counter (Cloudflare Worker, D1)                                              |
| `shared/`    | The report format and the request and answer shapes                                                |
| `tests/e2e/` | Browser tests, with stand-ins for the outside lists                                                |

## Licence

GPL-3.0-or-later. The rules keep their authors' licences, which the site's credits page lists.
