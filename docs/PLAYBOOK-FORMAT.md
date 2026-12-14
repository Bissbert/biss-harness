# Playbook (skill) format

Playbooks live in `src/biss_harness/skills/<group>/<name>.md` (groups: common, ctf, code, forge).
The agent sees only `name: description` in its system prompt and loads the full file with
`load_skill(name)`. The target is a small local model (a mixture-of-experts with a few billion active parameters, 64k
context, slow prefill), so playbooks must be SHORT and OPERATIONAL.

Rules
- File name = skill name, lowercase-hyphenated (e.g. `web-ctf.md`).
- Max ~110 lines / ~1200 tokens. No prose essays, no history, no emphasis spam (no ALL CAPS,
  no bold everywhere).
- Concrete commands that work on macOS (Homebrew) with the tools listed below. Use the
  harness tools by name where better than bash (read_file, grep, triage, decode, pcap, python,
  record, flags (bctf), logs, siem, sigma, ioc, yara_scan (bsoc), todo, notes, view_image, web_fetch, subagents).
- Every playbook ends with a "Don't" table (prohibition -> what to do instead) and a
  "Done when" checklist (definition of done).

Template

```
---
name: web-ctf
description: One line saying when to use this (shown in the system prompt index).
---
# Web CTF

## When
- bullet triggers

## Method
1. Step with the exact command(s) or tool call(s) to run, and what to look at in the output.
2. ...

## Cheat-sheet
- `command`  what it is for

## Don't
| Don't | Instead |
|---|---|
| Re-run the same failing payload | Change one variable at a time, note what you ruled out |

## Done when
- [ ] flag captured and recorded with record(kind="flag") / root cause recorded with evidence
```

Installed tools on this Mac: rg, tshark, file, strings, binwalk, exiftool, radare2/r2, gdb,
lldb, checksec, pwntools (`pwn` + python module), yara, volatility3 (`vol`), jq, nmap, objdump,
xxd, hashcat, john, sips, python3, openssl, curl, sqlite3, git, uv. NOT installed: ghidra,
zeek, sigma-cli, fd (mention `uv tool install sigma-cli` / `brew install` as optional).
