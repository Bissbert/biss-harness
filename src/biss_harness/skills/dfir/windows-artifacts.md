---
name: windows-artifacts
description: Offline Windows artefacts on a Mac: registry hives, EVTX, Prefetch, LNK, Amcache/Shimcache, MFT, browsers.
---
> Shared by bsoc and bctf. `logs`, `yara_scan`, `ioc` and `siem` exist in bsoc only; in bctf use the
> jq/rg/yara commands from the cheat-sheet instead. `flags` and `kind="flag"` exist in bctf only.

# Windows artefacts (offline, on macOS)

## When
- Files collected from a Windows host (KAPE-style triage folder, or extracted from an image).

## Setup (optional tools, install only what you need)
- EVTX: `cargo install evtx` (gives `evtx_dump`) or `uv tool install python-evtx` (`evtx_dump.py`)
- Registry: `uv tool install 'regipy[cli]'` (`regipy-dump`, `regipy-plugins-run`)
- Prefetch: `uv run --with windowsprefetch` (python); LNK: `exiftool` reads LNK files already
- MFT: `uv tool install analyzemft` (`analyzemft -f '$MFT' -o mft.csv`)

## Method
1. Hash the collection, record hostname and time zone:
   `regipy-dump SYSTEM -p '\ControlSet001\Control\ComputerName\ComputerName'` and
   `...\Control\TimeZoneInformation` (TimeZoneKeyName). Most artefacts store UTC; note exceptions.
2. Event logs (`C:\Windows\System32\winevt\Logs\`): export each to JSONL
   `evtx_dump -o jsonl Security.evtx > security.jsonl`, then `logs(security.jsonl, action="summary")`.
   Key IDs: Security 4624/4625/4634 (LogonType 2 local, 3 network, 10 RDP), 4648 explicit creds,
   4672 admin, 4688 process (if enabled), 4697/7045 service install, 4698 scheduled task,
   4720/4722/4732 account changes, 1102 log cleared. PowerShell Operational 4103/4104.
   TerminalServices-LocalSessionManager 21/24/25 (RDP). Sysmon 1/3/11/13/22 if present.
   `load_skill("log-hunting")` for pivots.
3. Registry hives (`SYSTEM`, `SOFTWARE`, `SAM`, `SECURITY`, `NTUSER.DAT`, `UsrClass.dat`, `Amcache.hve`):
   `regipy-plugins-run SOFTWARE -o software.json` (and for each hive), then `jq` / `grep`.
   Look at:
   - Run keys: `SOFTWARE\Microsoft\Windows\CurrentVersion\Run[Once]`, same under NTUSER.DAT
   - Services: `SYSTEM\ControlSet001\Services\*` ImagePath in user/temp dirs
   - UserAssist (NTUSER, ROT13 names: `decode(name, ops=["rot13"])`), RecentDocs, RunMRU, TypedPaths
   - ShimCache (`SYSTEM ...\Session Manager\AppCompatCache`) and Amcache (`Root\InventoryApplicationFile`): presence and SHA1 of executables
   - USB: `SYSTEM\ControlSet001\Enum\USBSTOR`, `SOFTWARE\Microsoft\Windows Portable Devices`
   - Accounts: SAM `SAM\Domains\Account\Users` (last logon, RID 500 status)
4. Prefetch (`C:\Windows\Prefetch\*.pf`, Win10+ are MAM-compressed): executable name, run count,
   last 8 run times, files referenced. Odd names or tools (`PSEXESVC`, `PROCDUMP`, `RCLONE`) are leads.
5. LNK and Jump Lists (`...\Recent\*.lnk`, `AutomaticDestinations`): `exiftool f.lnk` shows target
   path, volume serial, machine id, timestamps.
6. Scheduled tasks: `C:\Windows\System32\Tasks\*` are XML; `rg -l -i 'powershell|http|\\temp\\' Tasks/`.
7. MFT/USN: `analyzemft` CSV for file create/modify times in the window; compare `$SI` vs `$FN`
   times to spot timestomping.
8. Browsers: Chrome/Edge `History` (sqlite, `urls` and `downloads` tables, times are microseconds
   since 1601-01-01), Firefox `places.sqlite`. Copy before querying.
9. Build a UTC timeline from all sources; mark observed vs inferred; confirm each key event with
   a second artefact (e.g. 4688 event + Prefetch + Amcache for an execution).

## Cheat-sheet
- Windows FILETIME to Unix: `(ft / 10_000_000) - 11644473600`
- Chrome time: `datetime(visit_time/1000000 - 11644473600, 'unixepoch')` in sqlite3
- `jq -c 'select(.Event.System.EventID == 4624) | .Event.EventData | {TargetUserName, LogonType, IpAddress}' security.jsonl`
- `strings -el NTUSER.DAT | rg -i '\.exe'`  crude fallback when tools are missing
- `yara_scan(target="collection/", rule_path="rules/x.yar")`  sweep for a known sample

## Don't
| Don't | Instead |
|---|---|
| Treat ShimCache presence as proof of execution | Combine with Prefetch, Amcache, 4688, UserAssist |
| Mix local time and UTC | Check the TimeZoneInformation key, convert to UTC |
| Query hives/DBs in place | Work on copies; keep the original hashes |
| Ignore transaction logs (.LOG1/.LOG2) | Note dirty hives; regipy can apply logs |

## Done when
- [ ] Hostname, time zone and evidence hashes recorded
- [ ] Logons, executions and persistence recorded with artefact path and key/event id as evidence
- [ ] UTC timeline; each key event confirmed by two artefacts or marked inferred
