---
name: linux-forensics
description: Linux host forensics from a mounted image or collected files: logins, shell history, persistence, timeline.
---
> Shared by bsoc and bctf. `logs`, `yara_scan`, `ioc` and `siem` exist in bsoc only; in bctf use the
> jq/rg/yara commands from the cheat-sheet instead. `flags` and `kind="flag"` exist in bctf only.

# Linux forensics

## When
- A Linux disk image, a tarball of /etc /var/log /home, or a compromised Linux host to review (read-only).

## Method
1. Get the files read-only. ext4 does not mount natively on macOS: use sleuthkit
   (`fls -r -o <start> disk.img`, `icat`, `tsk_recover -e -o <start> disk.img root/`; optional
   `brew install sleuthkit`) or ask the user for a tarball collected on the host. Hash the evidence.
   Below `R=` is the root of the exported tree.
2. System facts: `cat $R/etc/os-release $R/etc/hostname`, `$R/etc/timezone` or the
   `$R/etc/localtime` link target. Record OS, hostname, time zone.
3. Accounts: `$R/etc/passwd` (UID 0 besides root, new users, shells on service accounts),
   `$R/etc/shadow` (recently changed: field 3 is days since epoch), `$R/etc/group` (sudo/wheel
   members), `$R/etc/sudoers` and `$R/etc/sudoers.d/*` (NOPASSWD entries).
4. Logins and auth:
   `logs($R/var/log/auth.log, action="failed_logins")` (Debian/Ubuntu) or `$R/var/log/secure` (RHEL);
   `logs(..., action="search", pattern="Accepted|sudo:.*COMMAND|useradd|session opened for user root")`.
   wtmp/btmp are binary: parse with `python`, `struct.iter_unpack("<hhi32s4s32s256shhiii4i20s", data)`
   (384-byte records: type, pad, pid, line, id, user, host, exit x2, session, tv_sec, tv_usec, addr).
   `journalctl --file $R/var/log/journal/*/system.journal` needs Linux; use docker if available.
5. User activity: `$R/root/.bash_history`, `$R/home/*/.bash_history`, `.zsh_history`,
   `.python_history`, `.mysql_history`, `.viminfo`, `.ssh/authorized_keys` (unknown keys,
   `command=` options), `.ssh/known_hosts` (where they went next).
6. Persistence (check each, record anything unexpected):
   - cron: `$R/etc/crontab`, `$R/etc/cron.*/*`, `$R/var/spool/cron/crontabs/*`
   - systemd: `$R/etc/systemd/system/*.service`, `*.timer`, user units in `~/.config/systemd/user/`
   - shells: `/etc/profile`, `/etc/profile.d/*`, `~/.bashrc`, `~/.profile`
   - `$R/etc/ld.so.preload` (should usually not exist), `$R/etc/rc.local`, init.d scripts
   - SSH: `$R/etc/ssh/sshd_config` (PermitRootLogin, AuthorizedKeysFile changes)
   - PAM: modified `$R/etc/pam.d/*` or extra `.so` in `$R/lib*/security/`
7. Suspicious files: world-writable dirs (`$R/tmp`, `$R/var/tmp`, `$R/dev/shm`), hidden
   dirs (`find $R -name '.*' -type d -path '*tmp*'`), new SUID files
   (`find $R -perm -4000 -type f`), recently modified binaries in `$R/usr/bin`. `triage` each.
8. Web servers: `$R/var/log/nginx/`, `$R/var/log/apache2/`, web roots for webshells
   (`rg -l 'eval\(|base64_decode|system\(|passthru' $R/var/www`). `load_skill("log-hunting")`.
9. Timeline: `fls -r -m / -o <start> disk.img > body.txt; mactime -b body.txt -d > timeline.csv`
   (sleuthkit), then focus on the incident window. Merge with log events in UTC.
10. Confirm each key finding with a second artefact (history line + log entry + file on disk).

## Cheat-sheet
- `rg -n 'Accepted (password|publickey)' auth.log`  successful SSH logins
- `awk -F: '$3 == 0' passwd`  UID 0 accounts
- `find $R -newermt '2026-01-01' ! -newermt '2026-01-03' -type f`  files modified in a window
- `dpkg -V` equivalent offline: compare `$R/var/lib/dpkg/info/*.md5sums` with `md5 -r` of files
- `gzcat $R/var/log/auth.log.*.gz | rg Accepted`  rotated logs

## Don't
| Don't | Instead |
|---|---|
| Trust file mtimes alone | Attackers timestomp; confirm with logs and inode change times |
| Mount images read-write | sleuthkit export or read-only mounts |
| Stop at the first persistence found | Check every persistence location in step 6 |
| Read the whole timeline into context | Filter to the incident window first |

## Done when
- [ ] OS, hostname, time zone and evidence hash recorded
- [ ] Logins, attacker commands and persistence recorded with file:line evidence
- [ ] UTC timeline of the incident window; key findings confirmed by a second artefact
