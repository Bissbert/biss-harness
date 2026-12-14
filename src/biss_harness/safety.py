"""Command classification, scope checks and the macOS sandbox profile for shell tools."""

from __future__ import annotations

import ipaddress
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path

HOME = str(Path.home())

# Never run, whatever the permission mode.
_BLOCK = [
    (re.compile(r"\brm\s+(-[a-zA-Z]*[rf][a-zA-Z]*\s+)+(/|~|\$HOME)(\s|/?\*?$|$)"), "recursive delete of / or home"),
    (re.compile(r"\b(mkfs|newfs_\w+|diskutil\s+(erase|partition|zero))"), "disk formatting"),
    (re.compile(r"\bdd\b.*\bof=/dev/"), "raw write to a device"),
    (re.compile(r":\(\)\s*\{\s*:\|:&\s*\};:"), "fork bomb"),
    (re.compile(r"\b(shutdown|reboot|halt)\b"), "power control"),
    (re.compile(r"\.omlx/settings\.json"), "reads the model server's API secrets"),
    (re.compile(r"\bsecurity\s+(find|dump)-\w*(password|keychain)"), "keychain secret access"),
    (re.compile(r"(curl|wget)[^|]*\|\s*(sudo\s+)?(ba|z)?sh\b"), "pipes a download into a shell"),
]

# Ask even in auto-edit mode.
_DANGER = re.compile(
    r"(^|[;&|]\s*|\s)(sudo|rm|rmdir|mv|chmod|chown|kill|killall|pkill|launchctl|crontab|"
    r"brew\s+(install|uninstall|upgrade)|pip3?\s+install|npm\s+(i|install)\s+-g|"
    r"git\s+(push|reset\s+--hard|clean\s+-[a-z]*f|checkout\s+--|rebase|branch\s+-D)|"
    r"docker\s+(rm|rmi|system\s+prune)|truncate|shred)\b"
)

# Talks to other hosts.
_NET = re.compile(
    r"(^|[;&|(]\s*|\s)(curl|wget|nc|ncat|netcat|socat|nmap|masscan|ssh|scp|sftp|ftp|telnet|"
    r"rsync|sqlmap|gobuster|ffuf|feroxbuster|dirb|nikto|hydra|nuclei|httpx|whatweb|wfuzz|"
    r"dig|nslookup|host|whois|openssl\s+s_client|git\s+(clone|fetch|pull|push)|"
    r"pip3?\s+install|npm\s+install|uv\s+(add|sync|pip)|brew\s+install)\b"
)

# Read-only commands that never need a prompt in "ask" mode.
_SAFE_FIRST = {
    "ls", "cat", "head", "tail", "wc", "file", "strings", "xxd", "hexdump", "od", "grep", "rg",
    "find", "fd", "pwd", "echo", "printf", "which", "type", "stat", "du", "df", "sort", "uniq",
    "cut", "tr", "awk", "sed", "jq", "diff", "cmp", "md5", "md5sum", "shasum", "sha256sum",
    "base64", "date", "env", "uname", "id", "whoami", "tree", "less", "column", "nl", "rev",
    "exiftool", "binwalk", "checksec", "readelf", "objdump", "otool", "nm", "tshark", "capinfos",
    "yara", "true", "false", "test", "realpath", "dirname", "basename",
}
_SAFE_GIT = re.compile(r"^git\s+(status|log|diff|show|branch|blame|rev-parse|ls-files|grep|remote\s+-v)\b")
_HOSTISH = re.compile(
    r"(?:https?://|ftp://|@)?((?:\d{1,3}\.){3}\d{1,3}|(?:[a-z0-9-]+\.)+[a-z]{2,}|localhost)(?::\d+)?",
    re.I,
)


@dataclass
class Verdict:
    level: str  # "safe" | "normal" | "danger" | "network" | "block"
    reason: str = ""
    hosts: list[str] = field(default_factory=list)


def classify(command: str) -> Verdict:
    for pattern, why in _BLOCK:
        if pattern.search(command):
            return Verdict("block", why)
    if _NET.search(command):
        hosts = sorted({m.group(1).lower() for m in _HOSTISH.finditer(command)})
        return Verdict("network", "contacts the network", hosts)
    if _DANGER.search(command):
        return Verdict("danger", "modifies or deletes state outside normal edits")
    if _is_read_only(command):
        return Verdict("safe")
    return Verdict("normal")


def _is_read_only(command: str) -> bool:
    if re.search(r"(>|>>|\btee\b|-i\b|--in-place|\$\(|`)", command):
        return False
    for part in re.split(r"\s*(?:\|\||&&|;|\|)\s*", command.strip()):
        if not part:
            continue
        if _SAFE_GIT.match(part):
            continue
        try:
            first = shlex.split(part)[0]
        except (ValueError, IndexError):
            return False
        if first not in _SAFE_FIRST:
            return False
    return True


class Scope:
    """Hosts/CIDRs the user authorised for network tools (CTF targets, lab ranges)."""

    def __init__(self, entries: list[str] | None = None):
        self.entries: list[str] = []
        for e in entries or []:
            self.add(e)

    def add(self, entry: str) -> None:
        entry = entry.strip().lower()
        if entry and entry not in self.entries:
            self.entries.append(entry)

    def remove(self, entry: str) -> None:
        if entry in self.entries:
            self.entries.remove(entry)

    def allows(self, host: str) -> bool:
        host = host.lower().split(":")[0]
        if host in ("localhost", "127.0.0.1", "::1"):
            return True
        for entry in self.entries:
            if "/" in entry:
                try:
                    if ipaddress.ip_address(host) in ipaddress.ip_network(entry, strict=False):
                        return True
                except ValueError:
                    continue
            elif entry.startswith("*."):
                if host == entry[2:] or host.endswith(entry[1:]):
                    return True
            elif host == entry:
                return True
        return False

    def all_in_scope(self, hosts: list[str]) -> bool:
        return bool(hosts) and all(self.allows(h) for h in hosts)


def sandbox_profile(mode: str, writable: list[Path]) -> str | None:
    """Seatbelt profile for sandbox-exec. 'workdir': writes only in writable paths.
    'no-network': additionally blocks non-localhost network."""
    if mode == "off":
        return None
    paths = [str(p.resolve()) for p in writable] + [
        "/private/tmp", "/private/var/folders", f"{HOME}/.cache", "/dev",
    ]
    allow = " ".join(f'(subpath "{p}")' for p in paths)
    rules = [
        "(version 1)",
        "(allow default)",
        "(deny file-write*)",
        f"(allow file-write* {allow})",
        f'(deny file-read* (literal "{HOME}/.omlx/settings.json"))',
    ]
    if mode == "no-network":
        rules += ['(deny network-outbound (remote ip "*:*"))', '(allow network-outbound (remote ip "localhost:*"))']
    return "\n".join(rules)
