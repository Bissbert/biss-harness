"""A profile = system prompt + tool set + playbooks + slash commands for one harness."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Callable, Iterable

from .tools.base import Tool

if TYPE_CHECKING:
    from .agent import Agent
    from .tools.base import ToolResult

SKILLS_ROOT = Path(__file__).parent / "skills"


# Argument completion for a command: a fixed list of choices, or a function
# (agent, text_after_command) -> iterable of "value" or ("value", "description").
ArgSpec = list[str] | Callable[["Agent", str], Iterable[str | tuple[str, str]]] | None


@dataclass
class Command:
    """A slash command. Only name, help and run are required; the rest drives /help,
    completion and argument checking in the terminal app (never the model)."""

    name: str
    help: str
    run: Callable[["Agent", str], None]
    args: ArgSpec = None
    usage: str = ""  # e.g. "[id]" shown in /help
    aliases: list[str] = field(default_factory=list)
    category: str = ""  # groups /help; empty -> the harness's own section
    hidden: bool = False

    def complete(self, agent: "Agent", text: str) -> list[tuple[str, str]]:
        """Candidates for the word being typed after the command name."""
        if self.args is None:
            return []
        if callable(self.args):
            try:
                raw = list(self.args(agent, text))
            except Exception:
                return []
        else:
            if " " in text.strip() or (text.endswith(" ") and text.strip()):
                return []
            raw = list(self.args)
        out = []
        for item in raw:
            out.append((item, "") if isinstance(item, str) else (str(item[0]), str(item[1])))
        return out


@dataclass
class Profile:
    name: str  # "ctf", "code", "forge"
    title: str  # banner title
    accent: str  # rich colour
    system_prompt: str  # must not contain anything that changes during a session
    tools: list[Tool]
    skill_dirs: list[str] = field(default_factory=list)  # sub-folders of skills/
    commands: list[Command] = field(default_factory=list)
    # Called once at start with the agent, e.g. to restore scope/findings
    on_start: Callable[["Agent"], None] | None = None
    # Text appended to the first user message of a session (environment facts)
    intro: Callable[["Agent"], str] | None = None
    default_effort: str = "low"
    default_sandbox: str = "workdir"
    # Optional CLI hooks: add_args(argparse.ArgumentParser), apply_args(agent, namespace)
    add_args: Callable[..., None] | None = None
    apply_args: Callable[["Agent", object], None] | None = None
    # Optional: inspect every tool result; return text to put in front of it (e.g. "flag found, finish")
    on_tool_result: Callable[["Agent", str, dict, "ToolResult"], str | None] | None = None

    def skills(self) -> dict[str, Path]:
        found: dict[str, Path] = {}
        for sub in ["common", *self.skill_dirs]:
            folder = SKILLS_ROOT / sub
            if folder.is_dir():
                for p in sorted(folder.glob("*.md")):
                    found[p.stem.lower()] = p
        user = Path("~/.config/biss-harness/skills").expanduser() / self.name
        if user.is_dir():
            for p in sorted(user.glob("*.md")):
                found[p.stem.lower()] = p
        return found

    def skill_index(self) -> str:
        rows = []
        for name, path in self.skills().items():
            first = ""
            for line in path.read_text().splitlines():
                if line.lower().startswith("description:"):
                    first = line.split(":", 1)[1].strip()
                    break
                if line.strip() and not line.startswith("#") and not first:
                    first = line.strip()
            rows.append(f"- {name}: {first[:110]}")
        return "\n".join(rows)
