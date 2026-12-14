"""Terminal-app settings, layered: defaults < user < project < command line.

These change only how the app looks and behaves for you; none of them reaches the model.

- user:    ~/.config/biss-harness/settings.toml, then settings-<harness>.toml
- project: <cwd>/.biss/settings.toml. A project folder can be written by the model or come
  from an untrusted download (CTF challenges), so only display keys are read from it
  (PROJECT_KEYS). Hooks, key bindings and approvals are user-level only; approvals you save
  "for this project" live under DATA_DIR, keyed by the project path.
"""

from __future__ import annotations

import hashlib
import json
import tomllib
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

from . import config as _config

THEMES = ("default", "bissbert", "bissbert-light", "mono")
DIFF_STYLES = ("unified", "split")
NOTIFY = ("off", "bell", "desktop", "both")
LINKS = ("off", "file", "vscode", "cursor", "zed")

PROJECT_KEYS = {"theme", "diff_style", "tool_lines", "show_turn_stats", "link_scheme", "notify",
                "notify_after", "paste_collapse_lines"}


@dataclass
class Settings:
    theme: str = "default"
    vi_mode: bool = False
    diff_style: str = "unified"
    tool_lines: int = 6  # lines of tool output shown before collapsing
    show_turn_stats: bool = True
    link_scheme: str = "file"  # clickable file paths (OSC 8)
    notify: str = "bell"  # when a long turn ends or an approval waits
    notify_after: float = 20.0  # seconds a turn must run before it notifies
    paste_collapse_lines: int = 8
    herdr: bool = True  # report working/idle/blocked to Herdr when inside it
    terminal_title: bool = True
    health_check: bool = True  # poll the model server while you type
    keys: dict[str, str] = field(default_factory=dict)  # action -> key, e.g. expand = "c-o"
    hooks: list[dict[str, Any]] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)  # files that were read

    @classmethod
    def load(cls, profile: str, cwd: Path | None = None, config_dir: Path | None = None) -> "Settings":
        s = cls()
        cdir = config_dir or _config.CONFIG_DIR
        for path in (cdir / "settings.toml", cdir / f"settings-{profile}.toml"):
            s._merge(path, user=True)
        if cwd is not None:
            s._merge(cwd / ".biss" / "settings.toml", user=False)
        return s

    def _merge(self, path: Path, user: bool) -> None:
        if not path.is_file():
            return
        try:
            with path.open("rb") as fh:
                data = tomllib.load(fh)
        except (OSError, tomllib.TOMLDecodeError) as exc:
            self.sources.append(f"{path} (ignored: {exc})")
            return
        known = {f.name: f for f in fields(self)}
        for key, value in data.items():
            if key not in known or key == "sources":
                continue
            if not user and key not in PROJECT_KEYS:
                continue
            if key == "keys" and isinstance(value, dict):
                self.keys.update({str(k): str(v) for k, v in value.items()})
            elif key == "hooks" and isinstance(value, list):
                self.hooks += [h for h in value if isinstance(h, dict)]
            else:
                default = getattr(self, key)
                if isinstance(default, bool) != isinstance(value, bool) or \
                        not isinstance(value, (float, int) if isinstance(default, float) else type(default)):
                    self.sources.append(f"{path}: {key} ignored (expected {type(default).__name__})")
                    continue
                setattr(self, key, value)
        self.sources.append(str(path))

    @property
    def warnings(self) -> list[str]:
        return [s for s in self.sources if "ignored" in s]


# ------------------------------------------------------------------ per-project approvals

def _project_file(cwd: Path) -> Path:
    digest = hashlib.sha256(str(cwd.resolve()).encode()).hexdigest()[:16]
    return _config.DATA_DIR / "projects" / f"{digest}.json"


def load_project_allow(cwd: Path) -> list[str]:
    try:
        data = json.loads(_project_file(cwd).read_text())
    except (OSError, ValueError):
        return []
    return [str(x) for x in data.get("allow", [])]


def save_project_allow(cwd: Path, key: str) -> None:
    path = _project_file(cwd)
    path.parent.mkdir(parents=True, exist_ok=True)
    allow = load_project_allow(cwd)
    if key not in allow:
        allow.append(key)
    path.write_text(json.dumps({"project": str(cwd.resolve()), "allow": allow}, indent=1))


def remove_project_allow(cwd: Path, key: str | None = None) -> list[str]:
    allow = [] if key is None else [k for k in load_project_allow(cwd) if k != key]
    path = _project_file(cwd)
    if path.exists():
        path.write_text(json.dumps({"project": str(cwd.resolve()), "allow": allow}, indent=1))
    return allow
