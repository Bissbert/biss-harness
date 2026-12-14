"""Tool definitions, registry and the context handed to every tool."""

from __future__ import annotations

import json

import traceback
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

if TYPE_CHECKING:
    from ..agent import Agent

# Risk classes drive the permission prompt:
#   read    - never asks
#   write   - asks in "ask" mode, auto in "auto-edit" and "yolo"
#   exec    - asks unless yolo (bash may further classify the command)
#   network - always asks unless the target is in scope or mode is yolo
RISKS = ("read", "write", "exec", "network")


@dataclass
class ToolResult:
    text: str
    is_error: bool = False
    # data: URLs of images to show the model in a follow-up user message (vision)
    images: list[str] = field(default_factory=list)
    # Short line for the UI; defaults to the first line of text
    summary: str | None = None


class ToolError(Exception):
    """Raise inside a tool for an expected failure; the message goes back to the model."""


@dataclass
class Tool:
    name: str
    description: str
    params: dict[str, Any]
    required: list[str]
    handler: Callable[..., ToolResult | str]
    risk: str = "read"
    # Optional: returns a one-line description of what the call will do, for confirmations.
    describe: Callable[[dict[str, Any]], str] | None = None

    def schema(self) -> dict[str, Any]:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": {
                    "type": "object",
                    "properties": self.params,
                    "required": self.required,
                },
            },
        }

    def validate(self, args: dict[str, Any]) -> str | None:
        missing = [r for r in self.required if r not in args or args[r] in (None, "")]
        if missing:
            return f"missing required argument(s): {', '.join(missing)}"
        unknown = [k for k in args if k not in self.params]
        if unknown:
            return (
                f"unknown argument(s): {', '.join(unknown)}. "
                f"Valid arguments: {', '.join(self.params)}"
            )
        for key, spec in self.params.items():
            if key not in args or args[key] is None:
                continue
            expected = spec.get("type")
            value = args[key]
            if expected == "integer" and isinstance(value, str) and value.lstrip("-").isdigit():
                args[key] = int(value)
            elif expected == "boolean" and isinstance(value, str):
                args[key] = value.lower() in ("true", "1", "yes")
            elif expected == "array" and isinstance(value, str):
                args[key] = _str_to_list(value)
            if "enum" in spec and args[key] not in spec["enum"]:
                return f"{key} must be one of {spec['enum']}"
        return None

    def run(self, ctx: "ToolContext", args: dict[str, Any]) -> ToolResult:
        try:
            result = self.handler(ctx, **args)
        except ToolError as exc:
            return ToolResult(f"error: {exc}", is_error=True)
        except KeyboardInterrupt:
            return ToolResult("error: interrupted by user", is_error=True)
        except Exception as exc:  # tool bugs must not kill the session
            tb = traceback.format_exc(limit=3)
            return ToolResult(f"error: {type(exc).__name__}: {exc}\n{tb}", is_error=True)
        if isinstance(result, str):
            result = ToolResult(result)
        return result


def tool(name: str, description: str, *, params: dict[str, Any] | None = None,
         required: list[str] | None = None, risk: str = "read",
         describe: Callable[[dict[str, Any]], str] | None = None) -> Callable[[Callable], Tool]:
    assert risk in RISKS

    def wrap(fn: Callable) -> Tool:
        return Tool(name, description.strip(), params or {}, required or [], fn, risk, describe)

    return wrap


@dataclass
class ToolContext:
    agent: "Agent"
    cwd: Path
    session_dir: Path

    @property
    def cfg(self):
        return self.agent.cfg

    def resolve(self, path: str) -> Path:
        p = Path(path).expanduser()
        if not p.is_absolute():
            p = self.cwd / p
        return p.resolve()

    def artifact_path(self, stem: str, suffix: str = ".txt") -> Path:
        out = self.session_dir / "outputs"
        out.mkdir(parents=True, exist_ok=True)
        n = len(list(out.iterdir())) + 1
        return out / f"{n:04d}-{stem}{suffix}"

    def confirm(self, action: str, detail: str = "") -> bool:
        return self.agent.ui.confirm(action, detail)

    def info(self, text: str) -> None:
        self.agent.ui.info(text)


def _str_to_list(value: str) -> list:
    """Small models often send '["a","b"]' or 'a, b' where a list is expected."""
    v = value.strip()
    if v.startswith("["):
        try:
            parsed = json.loads(v)
            if isinstance(parsed, list):
                return parsed
        except ValueError:
            pass
    if "," in v and "\n" not in v:
        return [part.strip() for part in v.split(",") if part.strip()]
    return [value]
