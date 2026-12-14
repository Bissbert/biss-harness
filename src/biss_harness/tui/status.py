"""Status-line data that costs no tokens: git branch and model-server health."""

from __future__ import annotations

import subprocess
import threading
import time
from pathlib import Path

import httpx


class GitBranch:
    def __init__(self, ttl: float = 10.0):
        self.ttl = ttl
        self._cache: dict[Path, tuple[float, str]] = {}

    def get(self, cwd: Path) -> str:
        hit = self._cache.get(cwd)
        if hit and time.monotonic() - hit[0] < self.ttl:
            return hit[1]
        try:
            out = subprocess.run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=cwd, capture_output=True,
                                 text=True, timeout=1)
            branch = out.stdout.strip() if out.returncode == 0 else ""
        except (OSError, subprocess.TimeoutExpired):
            branch = ""
        self._cache[cwd] = (time.monotonic(), branch)
        return branch


class Health:
    """Polls GET /models in the background; `ok` is None until the first answer."""

    def __init__(self, base_url: str, api_key: str | None, interval: float = 20.0, on_change=None, paused=None):
        self.url = base_url.rstrip("/") + "/models"
        self.headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
        self.interval = interval
        self.on_change = on_change
        self.paused = paused  # () -> bool: skip polls while a turn runs
        self.ok: bool | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def check(self) -> bool:
        try:
            ok = httpx.get(self.url, headers=self.headers, timeout=3.0).status_code < 500
        except httpx.HTTPError:
            ok = False
        if ok != self.ok:
            self.ok = ok
            if self.on_change:
                self.on_change(ok)
        return ok

    def start(self) -> None:
        if self._thread:
            return
        self._thread = threading.Thread(target=self._run, name="health", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            if self.paused is None or not self.paused():
                self.check()

    def stop(self) -> None:
        self._stop.set()
