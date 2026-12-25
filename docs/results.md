# Test results

Measured on December 25, 2026, on one Windows 10 computer.

## Harmless files

We scanned 19,968 files from Windows and from installed programs. 4,200 of them are types we look inside, so they got an answer. The other files, such as pictures and settings, didn't.

| Answer                 | Files | Share  |
| ---------------------- | ----- | ------ |
| Malicious              | 0     | 0%     |
| Suspicious             | 25    | 0.60%  |
| No known threats found | 4,175 | 99.40% |

All 25 Suspicious files are plug-ins from one maker of audio software. Their digital signature doesn't match their contents, and that is the reason we show. We used only our own scanner here, without asking the public lists.

Our limits are no Malicious answer and at most 2% Suspicious. These files come from one computer, so yours may give other numbers.

## Real malware

We haven't tested the scanner on real malware yet, so we don't know how much of it we miss.

In a review we tried to hide harmless copies of known tricks from it and found 12 ways. We closed 11 of them. The one that is left: some of our rules also match honest programs, so they give no warning. That includes our only rule for HijackLoader.

## Damaged files

Attackers can build files that crash a scanner. We damaged 12,600 programs, documents, PDFs, scripts and ZIP files at random and scanned each one in the engine that runs in your browser. None of them crashed or blocked it. The slowest took 0.5 seconds.

We also built 65 files of up to 5 MB that are meant to keep a scanner busy, such as a small Word file with 250 programs inside. All of them ended. The slowest took 10 seconds. An earlier build took 36 seconds for it while other work kept the computer busy. Our limit is 20 seconds, and the page stops any scan after 60.

## Speed

A program of 10 MB showed its fingerprints after 0.04 seconds and its result after 0.8 seconds, the middle of five runs. Right after a long row of other tests, that took 0.2 and 1.1 seconds. Our limits for a computer four times slower are 1 second and 10 seconds. We measured this in Chromium with the engine already loaded.

## Comparison with other tools

| What we compared                                                                          | Files | Result                                                                                                                |
| ----------------------------------------------------------------------------------------- | ----- | --------------------------------------------------------------------------------------------------------------------- |
| Our browser engine with our command-line scanner                                          | 1,091 | Every report is the same, byte for byte                                                                               |
| MD5, SHA-1 and SHA-256 with Python's hashlib                                              | 3,153 | All the same                                                                                                          |
| TLSH with our own second version in Python, because the official library didn't run there | 3,153 | All the same                                                                                                          |
| ssdeep with ppdeep, on files up to 2.5 MB                                                 | 2,450 | All the same                                                                                                          |
| Import hash with pefile 2024.8.26                                                         | 2,999 | 2,996 the same. pefile cuts long import names in the other 3                                                          |
| Signature check with Windows                                                              | 3,000 | We agree on every valid signature and every changed file. Windows can't judge 23 files whose signature matches for us |
| Signing time with Windows                                                                 | 1,898 | All the same                                                                                                          |
| Macros, links and embedded files with oletools 0.60.2                                     | 27    | All the same                                                                                                          |
| PDF objects with pikepdf 10.18.5                                                          | 28    | The same, but we also read versions that a later edit replaced                                                        |
| Exported STIX files with the OASIS validator, stix2-validator 3.3.2                       | 10    | All valid. It warns that the links to rules have no hash                                                              |

We made the Office files and PDFs for this ourselves. The comparisons with other tools ran on December 22, 2026, on earlier builds.

## Not tested yet

- Real phones. We only tried a small screen in a computer's browser.
- A screen reader. An automatic check for accessibility problems found none.
- Whether antivirus programs warn about this site.
- Whether people who don't work with computers understand the answers.

## Tested version

| File             | SHA-256                                                            |
| ---------------- | ------------------------------------------------------------------ |
| `engine_bg.wasm` | `613d0c6b42480e0da4acd7ca3d69ea79c14520c1d243686c2b71ecee8939c49a` |
| `rules.bin`      | `4d8e692eaba6064f7c4ed8ccaac41e83e70c5bdf2b9f834b27ca5f3e216a80e3` |
| `catalog.json`   | `887836f058db4655cfd2ec20be516c239515a72a45ec2cf146de2034caa5acde` |

The rule pack holds 6,215 rules. In 69 of them a match means Malicious, in 2,315 Suspicious. We show matches of the other 3,831 without counting them.
