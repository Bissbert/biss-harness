---
name: incident-triage
description: First hour of a security incident: scope it, preserve evidence, build a first timeline, decide next steps.
---
# Incident triage (first hour)

## When
- An alert, a suspicious host, a breach report, or evidence files (logs, images, pcaps) to assess.

## Method
1. Frame the incident in `notes` (keep it updated):
   what was reported, by whom, when (UTC), affected hosts/users/services, business impact,
   what is already done (reboots, password resets). Ask the user with `ask_user` for missing
   basics: time zone of the logs, which systems are in scope, what may be changed.
2. Evidence handling before analysis:
   - Copy evidence into `evidence/`, then `shasum -a 256 evidence/* > evidence/SHA256SUMS`
     and `chmod -R a-w evidence/`. Work on copies in `work/`.
   - Record each item: `record(kind="fact", title="evidence: auth.log", evidence="sha256 ...,
     source host, collected by, time", confidence="observed")`.
   - Volatile first if a live host is involved: memory, network connections, processes,
     then disks and logs. Collection on a live host only with the user's go-ahead.
3. Quick look at each source (one pass, no deep dives yet):
   - SIEM: `siem(action="indexes")`, then one aggregate per question (who, where, when) with
     `load_skill("splunk-spl")` or `load_skill("elastic-query")` for the syntax.
   - Logs: `logs(path, action="summary")`, `logs(path, action="failed_logins")`, `logs(path, action="timeline")`.
   - PCAP: `pcap(f, action="summary")`, `pcap(f, action="conversations")`.
   - Files/samples: `triage(path)` only; do not execute. Deep work in `malware-triage`.
   - Memory: `vol -f mem windows.info` then `load_skill("memory-forensics")`.
4. Seed indicators: from the report and the first pass, list IPs, domains, user names, hashes,
   file paths. `ioc(path=..., record=true)` pulls them out of a report or alert text;
   `record(kind="ioc", ...)` each other one with where it was seen.
5. Pivot once around each seed: same IP in other logs, same user on other hosts, same hash on
   other systems (`rg -F <ioc> work/ -l`). New hits become new seeds; keep the loop small.
6. First timeline (UTC): earliest sign of compromise, initial access guess, lateral movement,
   actions on objectives, last activity. Mark each entry observed or inferred.
7. Scope statement: hosts/accounts confirmed affected, suspected, and cleared, each with the
   evidence. Write it as a `record(kind="finding", severity=..., ...)`.
8. Recommend containment (isolate host, disable account, block IOC, rotate keys) to the user.
   Do not perform containment yourself unless the user explicitly asks.
9. Next steps: which playbook goes deeper (`log-hunting`, `malware-triage`, `memory-forensics`,
   `windows-artifacts`, `linux-forensics`, `macos-forensics`) and what evidence is still missing.

## Self-checks
- Each claim in the scope statement points to a recorded fact.
- A hypothesis that two searches failed to support gets marked "not supported", not kept alive.
- Absence of evidence in one log is not proof of absence: check retention and log coverage.
- Time zones: convert everything to UTC and say so.

## Cheat-sheet
- `shasum -a 256 f`  hash; `stat -f '%Sm %N' f`  mtime on macOS
- `rg -F -f iocs.txt work/ -n`  search a list of IOCs everywhere
- `logs(path, action="search", pattern="<regex>")`  targeted search
- `report(kind="incident", title=..., summary=...)`  draft from recorded items

## Don't
| Don't | Instead |
|---|---|
| Analyse originals or write into evidence/ | Hash, write-protect, work on copies |
| Run suspicious files to "see what they do" | Static triage; dynamic only in an isolated lab with approval |
| Contain, delete or reset things yourself | Recommend actions; the user decides and executes |
| Present inferences as facts | Mark confidence observed vs inferred in every record |
| Chase every lead at once | Rank leads in `todo`, one pivot loop at a time |

## Done when
- [ ] Evidence hashed and recorded, originals untouched
- [ ] Seed IOCs, first UTC timeline and scope statement recorded with evidence
- [ ] Containment recommendations and next steps given to the user
- [ ] `report(kind="incident", title=..., summary=...)` draft generated
