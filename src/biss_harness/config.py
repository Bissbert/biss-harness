"""Runtime configuration: endpoint, model, limits, paths.

Precedence: CLI flags > environment (BISS_*) > ~/.config/biss-harness/config.toml > defaults.
The oMLX API key is read from ~/.omlx/settings.json when not given explicitly; it is never logged.
"""

from __future__ import annotations

import json
import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

CONFIG_DIR = Path(os.environ.get("BISS_CONFIG_DIR", "~/.config/biss-harness")).expanduser()
DATA_DIR = Path(os.environ.get("BISS_DATA_DIR", "~/.local/share/biss-harness")).expanduser()

DEFAULT_MODEL = ""  # empty: use the first model the server offers; set `model` in config.toml


def _omlx_key() -> str | None:
    path = Path("~/.omlx/settings.json").expanduser()
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    auth = data.get("auth") or {}
    return auth.get("api_key") or None


@dataclass
class Config:
    base_url: str = "http://127.0.0.1:8000/v1"
    model: str = DEFAULT_MODEL
    api_key: str | None = field(default=None, repr=False)
    context_window: int = 65536
    # Compact once the prompt passes this fraction of the window.
    compact_at: float = 0.72
    max_output_tokens: int = 8192
    # Reasoning effort for normal turns; the chat template understands off/low/high/xhigh.
    effort: str = "low"
    temperature: float = 0.6
    top_p: float = 0.95
    top_k: int = 20
    # Tool output above this many characters is cut to head+tail; the full text goes to a file.
    tool_output_chars: int = 6000
    max_steps: int = 60
    request_timeout: float = 600.0
    permission_mode: str = "ask"  # ask | auto-edit | yolo
    sandbox: str = "workdir"  # off | workdir | no-network
    subagent_concurrency: int = 4

    @classmethod
    def load(cls, profile: str) -> "Config":
        cfg = cls()
        for path in (CONFIG_DIR / "config.toml", CONFIG_DIR / f"{profile}.toml"):
            if path.is_file():
                with path.open("rb") as fh:
                    for key, value in tomllib.load(fh).items():
                        if hasattr(cfg, key):
                            setattr(cfg, key, value)
        env_map = {
            "BISS_BASE_URL": "base_url",
            "BISS_MODEL": "model",
            "BISS_API_KEY": "api_key",
            "BISS_EFFORT": "effort",
            "BISS_PERMISSION": "permission_mode",
            "BISS_SANDBOX": "sandbox",
        }
        for env, attr in env_map.items():
            if os.environ.get(env):
                setattr(cfg, attr, os.environ[env])
        if os.environ.get("BISS_CONTEXT"):
            cfg.context_window = int(os.environ["BISS_CONTEXT"])
        if cfg.api_key is None:
            cfg.api_key = _omlx_key()
        return cfg

    @property
    def compact_threshold(self) -> int:
        return int(self.context_window * self.compact_at)


_SECRET_ENV_PREFIXES = ("BISS_SPLUNK_", "BISS_ELASTIC_")


def secret_env_names(config_dir: Path | None = None) -> set[str]:
    """Env vars that hold SIEM credentials: BISS_SPLUNK_* / BISS_ELASTIC_* and every
    variable a `*_env` key in soc.toml points to."""
    names = {k for k in os.environ if k.startswith(_SECRET_ENV_PREFIXES)}
    path = (config_dir or CONFIG_DIR) / "soc.toml"
    try:
        with path.open("rb") as fh:
            cfg = tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError):
        cfg = {}
    for sec in cfg.values():
        if isinstance(sec, dict):
            names |= {str(v) for k, v in sec.items() if k.endswith("_env") and v}
    return names


def child_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Environment for commands the model starts: the parent env minus SIEM credentials."""
    drop = secret_env_names()
    env = {k: v for k, v in os.environ.items() if k not in drop}
    env.update(extra or {})
    return env
