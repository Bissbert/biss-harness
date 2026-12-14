"""A small synchronous event bus. The agent emits, the terminal app subscribes.

Nothing here reaches the model: subscribers render, notify, record stats or run the user's
hooks. A failing subscriber is reported once and never breaks the agent loop.

Events (keyword data):
  turn_start    text
  turn_end      answer, seconds, interrupted
  tool_start    call, tool
  tool_end      call, result, seconds
  before_write  path (Path), tool          (emitted before a write tool runs)
  file_written  path (Path), tool
  confirm       action                      (an approval is waiting)
  confirm_done  action, allowed
  session_end
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Callable

Handler = Callable[..., Any]


class EventBus:
    def __init__(self) -> None:
        self._subs: dict[str, list[Handler]] = defaultdict(list)
        self.errors: list[str] = []

    def on(self, event: str, fn: Handler) -> Handler:
        self._subs[event].append(fn)
        return fn

    def off(self, event: str, fn: Handler) -> None:
        if fn in self._subs.get(event, []):
            self._subs[event].remove(fn)

    def emit(self, event: str, **data: Any) -> None:
        for fn in list(self._subs.get(event, [])):
            try:
                fn(**data)
            except Exception as exc:  # a subscriber must never break the agent
                msg = f"{event} handler {getattr(fn, '__name__', fn)!s} failed: {exc}"
                if msg not in self.errors:
                    self.errors.append(msg)
