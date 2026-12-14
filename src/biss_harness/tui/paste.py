"""Large pastes show as a short marker in the input box; the full text is sent."""

from __future__ import annotations

import re

PASTE_RE = re.compile(r"\[paste #(\d+) · \d+ lines\]")


class PasteStore:
    def __init__(self, collapse_lines: int = 8, collapse_chars: int = 1500):
        self.collapse_lines = collapse_lines
        self.collapse_chars = collapse_chars
        self.items: dict[int, str] = {}

    def add(self, text: str) -> str:
        """Return what to insert into the input box for a paste of `text`."""
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        n_lines = text.count("\n") + 1
        if n_lines <= self.collapse_lines and len(text) <= self.collapse_chars:
            return text
        key = len(self.items) + 1
        self.items[key] = text
        return f"[paste #{key} · {n_lines} lines]"

    def expand(self, line: str) -> str:
        return PASTE_RE.sub(lambda m: self.items.get(int(m.group(1)), m.group(0)), line)
