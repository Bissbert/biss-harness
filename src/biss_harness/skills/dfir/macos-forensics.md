---
name: macos-forensics
description: macOS forensics from collected files: unified logs, persistence, quarantine, TCC, KnowledgeC, shell history.
---
> Shared by bsoc and bctf. `logs`, `yara_scan`, `ioc` and `siem` exist in bsoc only; in bctf use the
> jq/rg/yara commands from the cheat-sheet instead. `flags` and `kind="flag"` exist in bctf only.

# macOS forensics

## When
- A macOS image or collection (e.g. a folder copy of /Library, /private/var, user homes), or a
  read-only review of a Mac.

## Method
1. Work on a copy or a read-only mount (`hdiutil attach -readonly image.dmg`). Hash the evidence.
   Below `R=` is the root of the collection, `U=$R/Users/<name>`.
2. System facts: `plutil -p $R/System/Library/CoreServices/SystemVersion.plist`, host name in
   `$R/Library/Preferences/SystemConfiguration/preferences.plist`, time zone via
   `$R/etc/localtime` link. Record them.
3. Persistence (most common first):
   - `$U/Library/LaunchAgents/*.plist`, `$R/Library/LaunchAgents/`, `$R/Library/LaunchDaemons/`:
     `plutil -p f.plist`; look at `ProgramArguments`, `RunAtLoad`, paths in /tmp, /Users/Shared,
     hidden dirs, unsigned binaries.
   - Login items / background items: `$U/Library/Application Support/com.apple.backgroundtaskmanagementagent/`
     or `$R/private/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-v*.btm`
     (`sfltool dumpbtm` on a live Mac).
   - `$R/etc/periodic/`, cron `$R/usr/lib/cron/tabs/`, shell rc files `$U/.zshrc`, `$U/.zprofile`.
   - Configuration profiles: `$R/private/var/db/ConfigurationProfiles/`.
4. Downloads and execution:
   - Quarantine DB: `sqlite3 "$U/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2" "select datetime(LSQuarantineTimeStamp+978307200,'unixepoch'), LSQuarantineAgentName, LSQuarantineDataURLString from LSQuarantineEvent order by 1"`
   - Extended attribute on a file: `xattr -l file` (`com.apple.quarantine`, `com.apple.metadata:kMDItemWhereFroms`).
   - Signatures: `codesign -dv --verbose=4 bin`, `spctl -a -vv bin` (do not execute it).
5. Privacy grants: `sqlite3 "$R/Library/Application Support/com.apple.TCC/TCC.db" "select service, client, auth_value, datetime(last_modified,'unixepoch') from access"`
   and the per-user `$U/Library/Application Support/com.apple.TCC/TCC.db`. Unexpected
   Full Disk Access, Accessibility or Screen Recording grants are strong leads.
6. Activity: KnowledgeC (`$U/Library/Application Support/Knowledge/knowledgeC.db`, table
   `ZOBJECT`, times + 978307200), `$U/.zsh_history`, `$U/.bash_history`, `$U/.zsh_sessions/`,
   Safari `$U/Library/Safari/History.db`, Chrome `$U/Library/Application Support/Google/Chrome/Default/History`.
7. Unified logs: needs a `.logarchive` (collected with `log collect`) or the live system:
   `log show --archive sys.logarchive --start '2026-01-01 10:00' --end '2026-01-01 12:00' --style json > window.json`.
   Useful predicates: `process == "sshd"`, `subsystem == "com.apple.securityd"`,
   `eventMessage CONTAINS[c] "authentication"`, `process == "tccd"`. Then `logs(window.json, action="search", ...)`.
   Install logs: `$R/private/var/log/install.log`.
8. Timeline: merge quarantine events, LaunchAgent plist mtimes (`stat -f '%Sm %N'`), TCC changes,
   shell history and log events in UTC. Mark observed vs inferred.
9. Confirm key findings twice (plist on disk + launchd log line, quarantine entry + file xattr).

## Cheat-sheet
- Mac absolute time: seconds since 2001-01-01, add 978307200 for Unix time
- `plutil -convert xml1 -o - f.plist`  binary plist to XML
- `sqlite3 db ".tables"`, `sqlite3 -header -csv db "select ..."`  quick DB views
- `mdls file`  Spotlight metadata (where-from, dates)
- `ls -la@ file`  show xattrs in listings

## Don't
| Don't | Instead |
|---|---|
| Open suspicious apps or plists by double click | `plutil -p`, `codesign -dv`, `strings` only |
| Query live DBs that are locked/in use | Copy them first (`cp db* work/`, include -wal/-shm) |
| Forget the 2001 epoch | Add 978307200 to Mac absolute times |
| Change TCC/launchd state on a live Mac | Read-only review; recommend changes to the user |

## Done when
- [ ] System facts and evidence hashes recorded
- [ ] Persistence, downloads, privacy grants and user activity reviewed, findings recorded with paths
- [ ] UTC timeline; key findings confirmed by a second artefact
