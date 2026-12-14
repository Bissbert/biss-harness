"""Completion for the prompt: slash commands with descriptions, their arguments, and fuzzy
@file paths relative to the agent's working directory."""

from __future__ import annotations

import os
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any, Iterable

from prompt_toolkit.completion import Completer, Completion
from prompt_toolkit.document import Document

if TYPE_CHECKING:
    from ..profile import Command

_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".mypy_cache", ".ruff_cache", ".pytest_cache",
              "dist", "build", ".tox", ".idea", ".DS_Store", "target"}
MAX_FILES = 20000


def fuzzy_score(query: str, cand: str) -> float | None:
    """Higher is better; None if `query` is not a subsequence of `cand` (case-insensitive).
    Prefix > word-start > contiguous > scattered; shorter candidates win ties."""
    if not query:
        return 0.0
    q, c = query.lower(), cand.lower()
    if c.startswith(q):
        return 1000 - len(c)
    base = c.rsplit("/", 1)[-1]
    if base.startswith(q):
        return 800 - len(c)
    pos = c.find(q)
    if pos >= 0:
        return 600 - pos - len(c) * 0.1
    i, score, last = 0, 300.0, -1
    for ch in q:
        j = c.find(ch, i)
        if j < 0:
            return None
        if last >= 0 and j != last + 1:
            score -= min(10, j - last)
        if j == 0 or c[j - 1] in "/_-. ":
            score += 5
        last, i = j, j + 1
    return score - len(c) * 0.1


def rank(query: str, items: Iterable[Any], key=lambda x: x, limit: int = 50) -> list[Any]:
    scored = []
    for it in items:
        s = fuzzy_score(query, key(it))
        if s is not None:
            scored.append((s, it))
    scored.sort(key=lambda x: -x[0])
    return [it for _, it in scored[:limit]]


class FileIndex:
    """Files under a directory, from `rg --files` (respects .gitignore) or a bounded walk.
    Cached per directory for 30 seconds."""

    def __init__(self, ttl: float = 30.0):
        self.ttl = ttl
        self._cache: dict[Path, tuple[float, list[str]]] = {}
        self._lock = threading.Lock()

    def files(self, root: Path) -> list[str]:
        with self._lock:
            hit = self._cache.get(root)
            if hit and time.monotonic() - hit[0] < self.ttl:
                return hit[1]
        files = self._scan(root)
        with self._lock:
            self._cache[root] = (time.monotonic(), files)
        return files

    def _scan(self, root: Path) -> list[str]:
        rg = shutil.which("rg")
        if rg:
            try:
                out = subprocess.run([rg, "--files", "--hidden", "-g", "!.git"], cwd=root, capture_output=True,
                                     text=True, timeout=3).stdout
                files = out.splitlines()[:MAX_FILES]
                if files:
                    dirs = {str(Path(f).parent) + "/" for f in files if "/" in f}
                    return sorted(dirs) + files
            except (OSError, subprocess.TimeoutExpired):
                pass
        found: list[str] = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
            rel = os.path.relpath(dirpath, root)
            prefix = "" if rel == "." else rel + "/"
            if prefix:
                found.append(prefix)
            found += [prefix + f for f in filenames]
            if len(found) > MAX_FILES:
                break
        return found


class PromptCompleter(Completer):
    """`agent` gives commands and cwd at completion time (so /cd and -C are honoured)."""

    def __init__(self, agent_getter, index: FileIndex | None = None):
        self.agent_getter = agent_getter
        self.index = index or FileIndex()

    # -------------------------------------------------------------- helpers

    def _commands(self) -> dict[str, "Command"]:
        agent = self.agent_getter()
        return dict(getattr(agent, "commands", {}) or {}) if agent else {}

    def _visible(self) -> list[tuple[str, "Command"]]:
        out = []
        for name, cmd in self._commands().items():
            if not getattr(cmd, "hidden", False) and name == "/" + cmd.name:
                out.append((name, cmd))
        return out

    # -------------------------------------------------------------- main

    def get_completions(self, document: Document, complete_event):
        text = document.text_before_cursor
        if text.startswith("/") and "\n" not in text:
            if " " not in text:
                yield from self._complete_command(text)
            else:
                yield from self._complete_args(text)
            return
        word = text.split()[-1] if text.split() and not text.endswith((" ", "\n")) else ""
        if word.startswith("@"):
            yield from self._complete_path(word)

    def _complete_command(self, text: str):
        cmds = self._visible()
        aliases = {}
        for name, cmd in self._commands().items():
            if name != "/" + cmd.name:
                aliases[name] = cmd
        pool = [(n, c, "") for n, c in cmds] + [(a, c, f"→ /{c.name}") for a, c in aliases.items()]
        for name, cmd, note in rank(text[1:], pool, key=lambda x: x[0][1:], limit=40):
            meta = (cmd.help + (f"  {note}" if note else ""))[:80]
            yield Completion(name, start_position=-len(text), display=name + (f" {cmd.usage}" if getattr(cmd, "usage", "") else ""),
                             display_meta=meta)

    def _complete_args(self, text: str):
        name, _, rest = text.partition(" ")
        cmd = self._commands().get(name)
        agent = self.agent_getter()
        if cmd is None or agent is None or not hasattr(cmd, "complete"):
            return
        word = "" if rest.endswith(" ") or not rest else rest.split()[-1]
        cands = cmd.complete(agent, rest)
        for value, meta in rank(word, cands, key=lambda x: x[0], limit=60):
            yield Completion(value, start_position=-len(word), display_meta=meta[:80])

    def _complete_path(self, word: str):
        agent = self.agent_getter()
        root = Path(getattr(agent, "cwd", ".")) if agent else Path(".")
        query = word[1:]
        if query.startswith(("/", "~")):
            base = Path(os.path.expanduser(query))
            folder = base if query.endswith("/") else base.parent
            try:
                names = sorted(p.name + ("/" if p.is_dir() else "") for p in folder.iterdir())[:500]
            except OSError:
                return
            stem = "" if query.endswith("/") else base.name
            head = query if query.endswith("/") else query[: len(query) - len(stem)]
            for n in rank(stem, names, limit=50):
                yield Completion("@" + head + n, start_position=-len(word), display=n)
            return
        for f in rank(query, self.index.files(root), limit=50):
            yield Completion("@" + f, start_position=-len(word), display=f)


# ------------------------------------------------------------------ argument helpers for commands

def complete_dirs(agent, text: str) -> list[tuple[str, str]]:
    """Directories for /cd and /allow, relative to the agent's cwd or absolute/~."""
    word = text.split()[-1] if text.split() and not text.endswith(" ") else ""
    base = Path(os.path.expanduser(word)) if word.startswith(("/", "~")) else Path(agent.cwd) / word
    folder = base if (word.endswith("/") or not word) else base.parent
    head = word if (word.endswith("/") or not word) else word[: len(word) - len(base.name)]
    try:
        subs = sorted(p.name for p in folder.iterdir() if p.is_dir() and not p.name.startswith("."))[:300]
    except OSError:
        return []
    out = [(head + n + "/", "") for n in subs]
    if not word:
        out.insert(0, ("..", "parent"))
    return out
