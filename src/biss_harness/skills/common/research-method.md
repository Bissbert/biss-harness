---
name: research-method
description: How to look things up (docs, man pages, writeups, CVEs) with web_fetch and verify before trusting them.
---
# Research method

## When
- You need a fact you are not sure of: a tool flag, a file format, a protocol detail, a known
  technique, a CVE, a past writeup for a similar challenge.
- The same approach failed twice and you need a new idea.

## Method
1. Write the question in one line in `notes`, as specific as possible:
   "volatility3 plugin to list Linux bash history" beats "volatility linux".
2. Local first (fast, no network, matches the installed version):
   `man <tool>`, `<tool> --help`, `<tool> -h | rg -i <word>`, `python -c "help(module.func)"`,
   `pydoc <module>`, `vol -h`, `tshark -G fields | rg -i <field>`.
3. Primary sources next, fetched with `web_fetch`:
   - Official docs or the project's README on GitHub (`https://github.com/<org>/<repo>`; raw
     files: `https://raw.githubusercontent.com/<org>/<repo>/HEAD/README.md`).
   - Specs and references: RFCs (`https://www.rfc-editor.org/rfc/rfcNNNN.txt`), MITRE ATT&CK
     (`https://attack.mitre.org/techniques/T1059/`), NVD for CVEs
     (`https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-YYYY-NNNN`).
4. Search when you have no URL: `web_fetch("https://html.duckduckgo.com/html/?q=<url-encoded query>")`
   and read the result links. Good query shapes:
   `"<exact error message>"`, `<tool> <flag> example`, `ctf writeup <distinctive string>`,
   `<file magic bytes> file format`, `site:github.com <function name> exploit`.
   For CTF writeups also try `https://ctftime.org/writeups` and GitHub repos named `*-writeups`.
5. Read only what answers the question: fetch one page, extract the command or fact, stop.
   Copy the exact command/snippet and the URL into `notes`.
6. Verify before trusting:
   - Run the found command on a small test case first (a copy, a sample file, a local service).
   - Check the version: docs for volatility2 or Python 2 often do not apply.
   - Prefer two independent sources for anything that drives a decision.
   - A writeup for a "similar" challenge is a hint, not the answer: re-derive it for your data.
7. Record what you learned and how sure you are, with `notes` or `record`, whichever exists in
   this harness: the fact, the source URL, and whether you tested it (observed) or only read it
   (inferred). Example note: `vol3 linux.bash lists bash history; tested on mem.lime: 42 lines (observed)`.
8. A fetch fails (403, captcha, timeout): try the raw/API version of the page, an archive copy
   (`http://archive.org/wayback/available?url=<url>`) or a different source before dropping the lead.

## Cheat-sheet
- `tldr <tool>` (optional `brew install tlrc`)  short examples
- `https://gtfobins.github.io/gtfobins/<binary>/`  shell escapes and SUID abuse
- `https://book.hacktricks.wiki/`  broad technique notes (verify before use)
- `https://docs.python.org/3/library/<module>.html`  Python stdlib
- `https://github.com/search?q=<q>&type=code` needs login; prefer DuckDuckGo with `site:github.com`

## Don't
| Don't | Instead |
|---|---|
| Copy a command from a page and run it on evidence | Test it on a copy or sample first |
| Trust a page because it ranks first | Prefer official docs; cross-check a second source |
| Fetch ten pages "to be safe" | One question, one or two pages, then act |
| Run downloaded scripts blindly | Read them first; run untrusted code only in a sandbox |
| Keep searching the same query | Rephrase with the exact error, a version, or a different angle |

## Done when
- [ ] The question has an answer with a source URL in `notes`
- [ ] The answer was tested locally, or recorded as inferred if it could not be
