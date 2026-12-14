"""Rendering helpers: side-by-side diffs, clickable paths, code blocks and the clipboard."""

from __future__ import annotations

import base64
import re
import shutil
import subprocess
import sys
from pathlib import Path
from urllib.parse import quote

from rich.table import Table
from rich.text import Text

_HUNK = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def split_diff(diff: str, width: int) -> Table:
    """Render a unified diff as two columns (old | new)."""
    col = max(20, (width - 9) // 2)
    t = Table(show_header=False, box=None, pad_edge=False, expand=True)
    t.add_column(width=4, justify="right", style="dim")
    t.add_column(width=col, overflow="fold")
    t.add_column(width=4, justify="right", style="dim")
    t.add_column(width=col, overflow="fold")
    old_no = new_no = 0
    dels: list[tuple[int, str]] = []
    adds: list[tuple[int, str]] = []

    def flush():
        for i in range(max(len(dels), len(adds))):
            a = dels[i] if i < len(dels) else (None, "")
            b = adds[i] if i < len(adds) else (None, "")
            t.add_row(str(a[0] or ""), Text(a[1], style="red" if a[0] else ""),
                      str(b[0] or ""), Text(b[1], style="green" if b[0] else ""))
        dels.clear()
        adds.clear()

    for line in diff.splitlines():
        if line.startswith(("---", "+++")):
            continue
        m = _HUNK.match(line)
        if m:
            flush()
            old_no, new_no = int(m.group(1)), int(m.group(2))
            t.add_row("", Text(line, style="cyan"), "", "")
            continue
        if line.startswith("-"):
            dels.append((old_no, line[1:]))
            old_no += 1
        elif line.startswith("+"):
            adds.append((new_no, line[1:]))
            new_no += 1
        else:
            flush()
            body = line[1:] if line.startswith(" ") else line
            t.add_row(str(old_no), Text(body, style="dim"), str(new_no), Text(body, style="dim"))
            old_no += 1
            new_no += 1
    flush()
    return t


def file_link(path: Path, scheme: str, line: int | None = None) -> str:
    """URL for an OSC 8 hyperlink; the path is percent-encoded so it cannot break out."""
    if scheme == "off":
        return ""
    p = quote(str(path.resolve()), safe="/")
    if scheme in ("vscode", "cursor"):
        return f"{scheme}://file{p}" + (f":{int(line)}" if line else "")
    if scheme == "zed":
        return f"zed://file{p}" + (f":{int(line)}" if line else "")
    return f"file://{p}"


_FENCE = re.compile(r"```[^\n]*\n(.*?)```", re.S)


def code_blocks(markdown: str) -> list[str]:
    return [m.group(1).rstrip("\n") for m in _FENCE.finditer(markdown)]


def copy_to_clipboard(text: str) -> str:
    """Copy via pbcopy / wl-copy / xclip, else OSC 52 (works over SSH in most terminals)."""
    for cmd in (["pbcopy"], ["wl-copy"], ["xclip", "-selection", "clipboard"]):
        if shutil.which(cmd[0]):
            try:
                subprocess.run(cmd, input=text, text=True, timeout=5, check=True)
                return cmd[0]
            except (OSError, subprocess.SubprocessError):
                continue
    if sys.stdout.isatty():
        sys.stdout.write("\x1b]52;c;" + base64.b64encode(text.encode()).decode() + "\x07")
        sys.stdout.flush()
        return "terminal (OSC 52)"
    return ""
