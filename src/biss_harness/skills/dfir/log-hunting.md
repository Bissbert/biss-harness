---
name: log-hunting
description: Hunt through auth, web and Windows (EVTX/JSON) logs: find attacks, pivot on IPs/users, build a timeline.
---
> Shared by bsoc and bctf. `logs`, `yara_scan`, `ioc` and `siem` exist in bsoc only; in bctf use the
> jq/rg/yara commands from the cheat-sheet instead. `flags` and `kind="flag"` exist in bctf only.

# Log hunting

## When
- auth.log/secure, web access/error logs, EVTX, JSON/JSONL/CSV exports from Splunk or Elastic
  (`logs` unwraps Splunk `result` rows and Elastic `_source` hits; dotted ECS names work).

## Method
0. Data still in a SIEM (bsoc): load `splunk-spl` or `elastic-query` and aggregate there first;
   pull a bounded result set with `siem(action="search", ...)` (saved as JSONL) and continue here.
1. Know the log: `logs(path, action="summary")` gives format, line count, time range, fields.
   Note the time zone. `logs` reads .evtx directly (after `bsoc --setup`); without it export
   first: `evtx_dump -o jsonl Security.evtx > security.jsonl`.
2. Find the loud things: `logs(path, action="top", field="src_ip")` (or user, status, EventID, uri,
   user_agent). Rare values matter as much as top values.
3. Attack patterns by log type:
   - Linux auth: `logs(path, action="failed_logins")`; then a success from the same IP after many
     failures = brute force success. `logs(path, action="search", pattern="Accepted|session opened|sudo:|useradd|usermod")`.
   - Web access: search `union.*select|%27|\.\./|/etc/passwd|<script|\$\{jndi|cmd=|wget|curl`,
     scanner user agents (`sqlmap|nikto|nuclei|gobuster|ffuf`), many 404s from one IP, then a 200
     on an odd path (webshell: `.php` in uploads, POSTs to a static-looking file).
   - Windows Security: 4625 failed logon, 4624 logon (LogonType 3 network, 10 RDP), 4672 admin
     logon, 4688 process creation, 4720 user created, 4732 added to group, 1102 log cleared,
     7045 service installed (System log), 4104 PowerShell script block, Sysmon 1 process,
     3 network, 11 file create, 13 registry set.
4. Pivot: take each suspicious IP/user/host and search it across all logs
   (`logs(path, action="search", pattern="<ip>")`, or `rg -F <ip> logs/ -n`). Record each pivot result.
5. Timeline: `logs(path, action="timeline")` around the window (first suspicious event minus 1 hour to
   last plus 1 hour). Merge sources by UTC time. Mark each step observed/inferred.
6. Record: IOCs (`kind="ioc"` in bsoc, `kind="finding"` in bctf: IP, user agent, path, account), findings (`kind="finding"`,
   severity, evidence = exact log lines with line numbers or record ids).
7. Re-check a key claim by a different path: e.g. a webshell seen in access logs is confirmed by
   the error log, the file on disk, or the process creation event.
8. A search returns nothing twice: check the field name, the time zone, the log rotation (`.1`,
   `.gz`: `gzcat f.gz | rg ...`), and whether the event type is logged at all.

## Cheat-sheet
- `jq -c 'select(.Event.System.EventID == 4624)' security.jsonl | head`  JSON filtering
- `jq -r '.Event.EventData.IpAddress' security.jsonl | sort | uniq -c | sort -rn`
- `awk '{print $1}' access.log | sort | uniq -c | sort -rn | head`  top client IPs
- `awk '$9 >= 500' access.log`  server errors (combined log format)
- `rg -n 'Failed password' auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -rn`
- `gzcat auth.log.*.gz | rg 'Accepted'`  rotated logs
- `log show --archive sys.logarchive --predicate 'process == "sshd"'`  macOS unified logs

## Don't
| Don't | Instead |
|---|---|
| Read whole logs into context | summary/top/search first, then small slices |
| Mix time zones | Convert to UTC and note the source zone |
| Call a single 404 burst an attack success | Look for the follow-up 200/new process/new account |
| Trust one log source for a conclusion | Confirm with a second source or artefact |
| Edit the original logs | Work on copies, keep hashes |

## Done when
- [ ] Suspicious activity described with exact log lines (file:line or record id) as evidence
- [ ] IOCs and findings recorded; UTC timeline of the incident window exists
- [ ] Key conclusion confirmed by a second source, or marked inferred
