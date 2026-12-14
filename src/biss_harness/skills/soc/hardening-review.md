---
name: hardening-review
description: Read-only config review of a host or service (SSH, web, TLS, accounts, macOS/Linux), CIS style.
---
# Hardening review (read-only)

## When
- The user asks to review the configuration of their own host, server, container or service.
- Config files were handed over for review.

## Rules of engagement
- Read-only: list, read and query. No config changes, restarts, package installs or scans of
  hosts the user does not own. Confirm the target and scope with `ask_user` if unclear.
- Every finding needs evidence (file:line or command output) and a concrete fix the user can apply.

## Method
1. Inventory in `notes`: OS and version, role, exposed services, who administers it.
   Linux: `cat /etc/os-release; uname -a`. macOS: `sw_vers; uname -a`.
2. Exposed surface:
   Linux `ss -tulpn`; macOS `lsof -nP -iTCP -sTCP:LISTEN; lsof -nP -iUDP`.
   From outside (own host only): `nmap -sV -p- --min-rate 1000 <host>`.
   Anything listening on 0.0.0.0 that should be local is a finding.
3. SSH: `sshd -T 2>/dev/null` (effective config) or read `/etc/ssh/sshd_config` and
   `sshd_config.d/*`. Check: `PermitRootLogin no`, `PasswordAuthentication no`,
   `KbdInteractiveAuthentication no`, `PubkeyAuthentication yes`, `MaxAuthTries <= 4`,
   `AllowUsers/AllowGroups` set, no weak `Ciphers/MACs/KexAlgorithms`.
4. Accounts and privilege: UID 0 accounts (`awk -F: '$3==0' /etc/passwd`), empty passwords
   (`sudo awk -F: '$2==""' /etc/shadow`, only if allowed), `NOPASSWD` in sudoers, members of
   sudo/wheel/admin, stale users, `authorized_keys` without owners.
5. Updates and services: Linux `apt list --upgradable` / `dnf check-update`; macOS
   `softwareupdate -l`. Disabled-but-installed services, old daemons (telnet, rsh, ftp).
6. OS controls:
   - Linux: firewall (`ufw status verbose`, `nft list ruleset`, `iptables -S`), `sysctl
     net.ipv4.ip_forward kernel.randomize_va_space fs.suid_dumpable`, SELinux/AppArmor status,
     world-writable files in PATH, SUID list (`find / -perm -4000 -type f 2>/dev/null`).
   - macOS: `fdesetup status` (FileVault), `csrutil status` (SIP), `spctl --status` (Gatekeeper),
     `/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate`, `sudo systemsetup -getremotelogin`,
     sharing services, auto-login (`defaults read /Library/Preferences/com.apple.loginwindow autoLoginUser`).
7. Web/TLS: read nginx/apache configs for `server_tokens`, directory listing (`autoindex`),
   security headers, exposed admin paths, TLS settings. Test own endpoints:
   `nmap --script ssl-enum-ciphers -p 443 <host>`, `openssl s_client -connect host:443 -tls1_1`
   (should fail), `curl -sI https://host | rg -i 'strict-transport|content-security|x-frame'`.
8. Secrets and files: `.env`, keys and backups in web roots (`find /var/www -name '*.bak' -o -name '.env'`),
   permissions on private keys (should be 600), world-readable configs with passwords.
   Do not print secret values into notes; record the path and the fact only.
9. Logging: is auth logging on, is there log rotation and off-host shipping, is time synced
   (`timedatectl`, `sntp -d time.apple.com` on macOS)?
10. Record each finding: `record(kind="finding", title=..., severity="critical|high|medium|low|info",
    evidence="<file:line or output>", confidence="observed")`. Re-run the check once before
    recording a high severity finding to rule out a misread.

## Cheat-sheet
- `grep -Ev '^\s*(#|$)' /etc/ssh/sshd_config`  effective lines only
- `systemctl list-units --type=service --state=running`  running services (Linux)
- `launchctl list | rg -v com.apple`  third-party launchd jobs (macOS)
- `stat -c '%a %U %n' file` (Linux), `stat -f '%Lp %Su %N' file` (macOS)  permissions
- `report(kind="incident", title=..., summary=...)` for the final deliverable

## Don't
| Don't | Instead |
|---|---|
| Change configs or restart services | Write the exact fix for the user to apply |
| Scan hosts outside the agreed scope | Only the user's own hosts, confirmed in notes |
| Copy secret values into notes or reports | Record path, type and permission problem only |
| Report a finding without evidence | Quote the config line or command output |
| Rate everything high | Severity by exposure and impact; explain the rating |

## Done when
- [ ] Scope and inventory recorded
- [ ] Each area (surface, SSH, accounts, updates, OS controls, web/TLS, secrets, logging) checked or marked n/a
- [ ] Findings recorded with severity, evidence and fix; summary handed to the user
