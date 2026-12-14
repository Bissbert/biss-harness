---
name: splunk-spl
description: Hunt in Splunk with SPL: find the data, aggregate first, pivot, and the common Windows/Linux/web/proxy searches.
---
# Splunk hunting (SPL)

## When
- A Splunk instance is configured (`siem(action="status")`), or the user pastes SPL or a Splunk
  export (JSON/CSV: use `logs` on the file; `result` rows are unwrapped).

## Method
1. Find the data: `siem(action="indexes")`, then per index
   `siem(action="search", query="index=<i> | stats count by sourcetype, source, host | sort -count", earliest="-7d")`.
   `siem(action="fields", index="<i>")` lists field names with sample values.
2. Fix the time range first (`earliest="-24h"`, `"-7d@d"`, ISO `2026-03-01T00:00:00`). Splunk
   shows times in the user's zone; `| eval t=strftime(_time, "%Y-%m-%dT%H:%M:%SZ")` for UTC
   (or note the zone).
3. Aggregate before raw events: `stats count, dc(x), values(y), min(_time), max(_time) by z`.
   Pull raw events only for a narrow slice (`| head 50`, `| table _time host user src ...`).
4. Pivot: each suspicious value becomes the next search across all indexes
   (`index=* "<ip>" | stats count by index, sourcetype, host`). Record the query as evidence.
5. Save the final queries in the report; they are the reproducible proof.

## Searches
Windows Security (Splunk TA for Windows: `EventCode`, `Account_Name`, `Source_Network_Address`,
`Logon_Type`; XML sourcetype `XmlWinEventLog`: `TargetUserName`, `IpAddress`, `LogonType`):
- Brute force / spraying:
  `index=wineventlog EventCode=4625 | stats count dc(Account_Name) as users values(Account_Name) as names by Source_Network_Address | where count>20 | sort -count`
- Success after failures:
  `index=wineventlog (EventCode=4625 OR EventCode=4624) | stats count(eval(EventCode=4625)) as fails count(eval(EventCode=4624)) as ok values(Account_Name) as users by Source_Network_Address | where fails>10 AND ok>0`
- New services / users / group changes: `EventCode IN (7045, 4697, 4720, 4732, 4728, 4756)`
- Log cleared: `EventCode IN (1102, 104)`
- Process creation (4688 or Sysmon 1):
  `index=sysmon EventCode=1 | stats count by Image, ParentImage, CommandLine | sort count` (rare first)
- Encoded PowerShell: `index=* (CommandLine="*-enc*" OR CommandLine="*-EncodedCommand*" OR CommandLine="*FromBase64String*")`
- PowerShell 4104 script blocks: `index=* EventCode=4104 | search ScriptBlockText="*DownloadString*" OR ScriptBlockText="*IEX*"`
Linux / web / network:
- sshd: `index=linux sourcetype=linux_secure "Failed password" | rex "from (?<src>\S+)" | stats count by src`
- Web: `index=web status>=400 | stats count by clientip, status | sort -count`; webshell hunt
  `index=web method=POST uri_path="*.php" | stats count dc(clientip) by uri_path | where count<20`
- Beaconing: `index=proxy | bin _time span=1m | stats count by src, dest, _time | stats count stdev(count) as sd by src, dest | where count>50 AND sd<2`
- Rare domains: `index=dns | stats count by query | where count<3`
Useful commands: `tstats` (fast on accelerated/indexed fields: `| tstats count where index=* by index, sourcetype`),
`transaction`, `streamstats`, `eventstats`, `rex`, `iplocation`, `lookup`, `timechart span=1h`.

## Read-only rule
The `siem` tool refuses `delete`, `collect`, `outputlookup`, `outputcsv`, `sendemail`, `sendalert`,
`script`, `run`, `rest`, `map` and similar. Do not try to work around it; if the user needs
such a command, give it to them to run.

## Don't
| Don't | Instead |
|---|---|
| `index=*` over all time | One index, a bounded window, then widen |
| Pull thousands of raw events | stats/tstats first, raw only for a slice |
| Conclude "not present" from 0 results | Check index, sourcetype, field names and time range |
| Trust field names from memory | `siem(action="fields")`; TA vs XML sourcetypes differ |

## Done when
- [ ] Each claim backed by a query and its result (saved JSONL path or row)
- [ ] Time range and time zone stated; queries reproducible
- [ ] IOCs and findings recorded
