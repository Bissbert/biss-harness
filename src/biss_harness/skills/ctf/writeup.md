---
name: writeup
description: Document a CTF solve or incident: record facts while working, build the report, verify it reproduces.
---
# Writeup

## When
- During any solve or investigation (recording as you go), and at the end to produce the
  writeup (CTF) or incident report.

## While working
1. Record the moment something is confirmed, not at the end (context can be compacted):
   - `record(kind="fact", title=..., evidence=..., confidence="observed")`  things you saw
   - `record(kind="fact", ..., confidence="inferred")`  conclusions not yet proven
   - `record(kind="finding", title=..., severity="high", evidence=..., path=...)`  vulnerabilities, incident findings
   - `record(kind="ioc", ...)`  IPs, domains, hashes, paths, accounts
   - `record(kind="flag", ...)`  only after re-triggering it a second way
   - `record(list=true)`  show everything recorded so far (use it after a context compaction)
   Severity values: info, low, medium, high, critical.
2. Evidence must be concrete: the command and the relevant output lines, file:line, packet or
   stream number, offset, event record id. Short, exact, copyable.
3. Save scripts in the session dir with clear names (`solve.py`, `exploit.py`, `decode_layer2.py`)
   and mention the path in the record.
4. Dead ends count too: one `notes` line per failed approach and why it failed. They save time
   in the report and stop you from retrying them.

## Building the report
1. Check the records first with `record(list=true)`; add anything missing. Then generate the draft:
   `report(kind="writeup", title="<challenge name>", summary="<one paragraph>")` for a CTF,
   `report(kind="incident", title="<incident name>", summary="<what happened, impact, status>")`
   for an incident. It builds markdown from recorded items.
2. Read the draft with `read_file` and fill the gaps with `edit_file`:
   - CTF: summary (one paragraph), challenge info, recon, the key insight, step-by-step solve
     with commands and outputs, the solve script, the flag, lessons and dead ends.
   - Incident: executive summary (what happened, impact, status), scope (hosts/accounts
     confirmed, suspected, cleared), UTC timeline, findings with severity and evidence, IOC
     table, root cause, containment and remediation recommendations, open questions.
3. Separate facts from inferences: inferred items say "likely" and name the missing evidence.
4. Reproduce before you finish: run the solve script from a clean state (or re-run the key
   queries for an incident) and confirm the output matches the report.
5. Hygiene: redact secrets and personal data that are not needed, defang IOCs in prose
   (`hxxp://evil[.]com`, `10.0.0[.]5`), keep raw IOCs only in the IOC table.
6. Save the final file (e.g. `writeup.md` or `incident-report.md`) and tell the user its path.

## Cheat-sheet
- Timeline row: `2026-01-01T10:42:13Z | host | source | event | evidence | observed/inferred`
- Severity: critical (active compromise or trivial remote takeover), high (exploitable, data or
  control at risk), medium (needs conditions), low, info
- Command block: show the command, then 3-10 relevant output lines, not the full dump
- Flag line: `Flag: flag{...}` exactly as accepted

## Don't
| Don't | Instead |
|---|---|
| Write everything from memory at the end | Record each fact as soon as it is confirmed |
| Paste full tool output | Quote the lines that prove the point |
| Present a guess as a fact | Mark inferred items and what would confirm them |
| Leave secrets or real personal data in the report | Redact; keep only what the reader needs |
| Ship a report whose script was never re-run | Reproduce from a clean state first |

## Done when
- [ ] Every claim in the report traces to a recorded item with evidence
- [ ] Solve script or key queries re-run and match the report
- [ ] Report saved to a file and its path given to the user
