"""Telling you what the agent is doing when you are looking elsewhere: terminal bell,
desktop notification, terminal title and Herdr agent status.

Only fixed strings and the harness name go into notifications and escape sequences; model
or file text never does.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys

_SAFE = re.compile(r"[^A-Za-z0-9 ._·:-]")


def _safe(text: str) -> str:
    return _SAFE.sub("", text)[:80]


def _tty() -> bool:
    try:
        return sys.stdout.isatty()
    except (OSError, ValueError):
        return False


def bell() -> None:
    if _tty():
        sys.stdout.write("\a")
        sys.stdout.flush()


def desktop(title: str, message: str) -> None:
    title, message = _safe(title), _safe(message)
    try:
        if sys.platform == "darwin" and shutil.which("osascript"):
            subprocess.Popen(["osascript", "-e", f'display notification "{message}" with title "{title}"'],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        elif shutil.which("notify-send"):
            subprocess.Popen(["notify-send", title, message], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError:
        pass


def notify(mode: str, title: str, message: str) -> None:
    if mode in ("bell", "both"):
        bell()
    if mode in ("desktop", "both"):
        desktop(title, message)


def set_title(text: str) -> None:
    if _tty():
        sys.stdout.write(f"\x1b]2;{_safe(text)}\x07")
        sys.stdout.flush()


class Herdr:
    """Report agent state to Herdr (when running inside one of its panes)."""

    SOURCE = "biss-harness"

    def __init__(self, agent_label: str, enabled: bool = True):
        self.pane = os.environ.get("HERDR_PANE_ID", "")
        self.enabled = enabled and os.environ.get("HERDR_ENV") == "1" and bool(self.pane) and bool(shutil.which("herdr"))
        self.label = _safe(agent_label).replace(" ", "-") or "biss"
        self.seq = 0
        self.state = ""

    def _run(self, *args: str) -> None:
        try:
            subprocess.Popen(["herdr", "pane", *args], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             stdin=subprocess.DEVNULL)
        except OSError:
            self.enabled = False

    def report(self, state: str) -> None:
        if not self.enabled or state == self.state:
            return
        self.state = state
        self.seq += 1
        self._run("report-agent", self.pane, "--source", self.SOURCE, "--agent", self.label, "--state", state,
                  "--seq", str(self.seq))

    def release(self) -> None:
        if self.enabled and self.state:
            self.seq += 1
            self._run("release-agent", self.pane, "--source", self.SOURCE, "--agent", self.label, "--seq", str(self.seq))
            self.state = ""
