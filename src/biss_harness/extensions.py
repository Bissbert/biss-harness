"""Your own extensions: hooks (shell commands on events) and slash commands from Markdown files.

Hooks come only from your user settings (~/.config/biss-harness/settings*.toml), never from a
project folder. Their output is shown to you and not sent to the model.

    [[hooks]]
    event = "file_written"      # file_written | turn_end | tool_end | session_start | session_end
    match = "*.py"              # glob on the file path (file_written) or tool name (tool_end)
    command = "ruff check {path}"   # {path} is shell-quoted; also in $BISS_HOOK_PATH
    timeout = 30

Slash commands: ~/.config/biss-harness/commands/*.md (every harness), commands/<harness>/*.md,
and <project>/.biss/commands/*.md. The file body is the prompt; $ARGUMENTS is replaced by what
you type after the command. An optional first line "description: ..." is shown in /help.
They cost tokens only when you use them, like typing the text yourself.
"""

from __future__ import annotations

import fnmatch
import shlex
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from . import config as _config
from .config import child_env

HOOK_EVENTS = ("file_written", "turn_end", "tool_end", "session_start", "session_end")


@dataclass
class HookResult:
    command: str
    code: int
    output: str


class Hooks:
    def __init__(self, hooks: list[dict[str, Any]], cwd_getter: Callable[[], Path], show: Callable[[HookResult], None]):
        self.hooks = [h for h in hooks if h.get("event") in HOOK_EVENTS and h.get("command")]
        self.cwd_getter = cwd_getter
        self.show = show

    def attach(self, events) -> None:
        events.on("file_written", lambda path, tool, **_: self.fire("file_written", str(path), path=str(path)))
        events.on("tool_end", lambda call, **_: self.fire("tool_end", call.name))
        events.on("turn_end", lambda **_: self.fire("turn_end", ""))

    def fire(self, event: str, subject: str = "", path: str = "") -> list[HookResult]:
        results = []
        for h in self.hooks:
            if h["event"] != event:
                continue
            pattern = h.get("match", "*")
            if subject and not (fnmatch.fnmatch(subject, pattern) or fnmatch.fnmatch(Path(subject).name, pattern)):
                continue
            cmd = str(h["command"]).replace("{path}", shlex.quote(path) if path else "")
            try:
                proc = subprocess.run(["/bin/bash", "-c", cmd], cwd=self.cwd_getter(), capture_output=True, text=True,
                                      errors="replace", timeout=float(h.get("timeout", 30)),
                                      env=child_env({"BISS_HOOK_EVENT": event, "BISS_HOOK_PATH": path}))
                res = HookResult(cmd, proc.returncode, (proc.stdout + proc.stderr).strip())
            except subprocess.TimeoutExpired:
                res = HookResult(cmd, -1, "timed out")
            except OSError as exc:
                res = HookResult(cmd, -1, str(exc))
            results.append(res)
            self.show(res)
        return results


# ------------------------------------------------------------------ user slash commands

@dataclass
class UserCommand:
    name: str
    description: str
    body: str
    source: Path

    def render(self, arguments: str) -> str:
        if "$ARGUMENTS" in self.body:
            return self.body.replace("$ARGUMENTS", arguments)
        return self.body + (f"\n\n{arguments}" if arguments else "")


def _parse(path: Path) -> UserCommand | None:
    try:
        text = path.read_text()
    except OSError:
        return None
    desc = ""
    lines = text.splitlines()
    if lines and lines[0].strip() == "---":  # front matter
        end = next((i for i, l in enumerate(lines[1:], 1) if l.strip() == "---"), None)
        if end:
            for l in lines[1:end]:
                if l.lower().startswith("description:"):
                    desc = l.split(":", 1)[1].strip()
            lines = lines[end + 1:]
    elif lines and lines[0].lower().startswith("description:"):
        desc = lines[0].split(":", 1)[1].strip()
        lines = lines[1:]
    body = "\n".join(lines).strip()
    if not body:
        return None
    name = path.stem.lower().replace(" ", "-")
    return UserCommand(name, desc or body.splitlines()[0][:70], body, path)


def load_user_commands(profile: str, cwd: Path | None) -> list[UserCommand]:
    found: dict[str, UserCommand] = {}
    roots = [_config.CONFIG_DIR / "commands", _config.CONFIG_DIR / "commands" / profile]
    if cwd is not None:
        roots.append(cwd / ".biss" / "commands")
    for root in roots:
        if root.is_dir():
            for p in sorted(root.glob("*.md")):
                cmd = _parse(p)
                if cmd:
                    found[cmd.name] = cmd
    return list(found.values())
