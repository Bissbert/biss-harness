"""Keyboard input while a turn runs.

The turn keeps the main thread. While it runs, a reader thread puts the terminal into
no-echo cbreak mode (so typing does not scribble over the live output) and:
- Esc stops the turn, exactly like Ctrl-C (SIGINT to our process group);
- Enter queues the line as the next message, sent when the turn ends;
- unfinished text is put back into the input box for the next prompt.
The reader pauses while the turn opens its own prompt (approvals, questions).
"""

from __future__ import annotations

import codecs
import os
import select
import signal
import sys
import threading
import time
from contextlib import contextmanager
from typing import Callable

try:
    import termios
except ImportError:  # not a POSIX terminal
    termios = None  # type: ignore[assignment]


def interrupt_turn() -> None:
    """What Ctrl-C does: SIGINT to the foreground process group (us and our children)."""
    try:
        os.killpg(os.getpgrp(), signal.SIGINT)
    except OSError:
        os.kill(os.getpid(), signal.SIGINT)


class KeyParser:
    """Turns raw terminal input into queued lines, the unfinished line and Esc presses."""

    PASTE_START, PASTE_END = "\x1b[200~", "\x1b[201~"

    def __init__(self, on_esc: Callable[[], None]):
        self.on_esc = on_esc
        self.lines: list[str] = []
        self.partial = ""
        self._dec = codecs.getincrementaldecoder("utf-8")(errors="ignore")
        self._in_paste = False

    def feed(self, data: bytes) -> None:
        s = self._dec.decode(data)
        i = 0
        while i < len(s):
            if self._in_paste:
                end = s.find(self.PASTE_END, i)
                if end < 0:
                    self.partial += s[i:]
                    return
                self.partial += s[i:end]
                self._in_paste = False
                i = end + len(self.PASTE_END)
                continue
            ch = s[i]
            if ch == "\x1b":
                if i + 1 >= len(s):  # a lone Esc (sequences arrive in one read)
                    self.on_esc()
                    i += 1
                    continue
                if s.startswith(self.PASTE_START, i):
                    self._in_paste = True
                    i += len(self.PASTE_START)
                    continue
                nxt = s[i + 1]
                if nxt == "\x1b":  # Esc Esc
                    self.on_esc()
                    i += 2
                    continue
                if nxt in "[O":  # CSI / SS3 (arrows, function keys): skip
                    j = i + 2
                    while j < len(s) and not ("\x40" <= s[j] <= "\x7e"):
                        j += 1
                    i = j + 1
                    continue
                i += 2  # Alt+key: ignore
                continue
            if ch in "\r\n":
                if self.partial.strip():
                    self.lines.append(self.partial)
                self.partial = ""
            elif ch in "\x7f\x08":
                self.partial = self.partial[:-1]
            elif ch == "\x15":  # Ctrl-U
                self.partial = ""
            elif ch == "\x17":  # Ctrl-W
                self.partial = self.partial.rstrip().rpartition(" ")[0]
                self.partial += " " if self.partial else ""
            elif ch == "\t" or ord(ch) >= 32:
                self.partial += ch
            i += 1

    def take(self) -> tuple[list[str], str]:
        lines, partial = self.lines, self.partial
        self.lines, self.partial = [], ""
        return lines, partial


class TypeAhead:
    def __init__(self, on_esc: Callable[[], None] = interrupt_turn, stream=None):
        self.stream = stream or sys.stdin
        self.parser = KeyParser(on_esc)
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._paused = threading.Event()
        self._lock = threading.Lock()
        self._saved = None
        self.fd = -1

    @property
    def active(self) -> bool:
        return self._thread is not None

    def preview(self) -> str:
        p = self.parser
        parts = [*p.lines, p.partial] if p.partial else list(p.lines)
        return " ⏎ ".join(x.replace("\n", " ") for x in parts)

    def start(self) -> None:
        if termios is None or self._thread is not None:
            return
        try:
            self.fd = self.stream.fileno()
            if not os.isatty(self.fd):
                return
            self._saved = termios.tcgetattr(self.fd)
        except (OSError, ValueError, termios.error):
            return
        self._raw()
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="typeahead", daemon=True)
        self._thread.start()

    def _raw(self) -> None:
        mode = termios.tcgetattr(self.fd)
        mode[3] &= ~(termios.ECHO | termios.ICANON)
        mode[6][termios.VMIN] = 1
        mode[6][termios.VTIME] = 0
        termios.tcsetattr(self.fd, termios.TCSANOW, mode)
        _out("\x1b[?2004h")  # bracketed paste, so a pasted newline is not Enter

    def _restore(self) -> None:
        if self._saved is not None:
            termios.tcsetattr(self.fd, termios.TCSANOW, self._saved)
        _out("\x1b[?2004l")

    def _run(self) -> None:
        while not self._stop.is_set():
            if self._paused.is_set():
                time.sleep(0.03)
                continue
            with self._lock:
                if self._paused.is_set() or self._stop.is_set():
                    continue
                try:
                    ready, _, _ = select.select([self.fd], [], [], 0.05)
                    data = os.read(self.fd, 4096) if ready else b""
                except (OSError, ValueError):
                    return
            if data:
                self.parser.feed(data)

    def stop(self) -> tuple[list[str], str]:
        if self._thread is not None:
            self._stop.set()
            self._thread.join(timeout=1)
            self._thread = None
            self._restore()
        return self.parser.take()

    @contextmanager
    def paused(self):
        """For prompts opened during a turn: give the terminal back, then take it again."""
        if self._thread is None:
            yield
            return
        self._paused.set()
        with self._lock:  # wait until the reader is out of select/read
            pass
        self._restore()
        try:
            yield
        finally:
            self._raw()
            self._paused.clear()


def _out(seq: str) -> None:
    try:
        if sys.stdout.isatty():
            sys.stdout.write(seq)
            sys.stdout.flush()
    except (OSError, ValueError):
        pass
