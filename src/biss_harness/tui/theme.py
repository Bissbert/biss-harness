"""Colour themes. A harness keeps its own accent hue; the theme decides the exact shade."""

from __future__ import annotations

from dataclasses import dataclass

# Bissbert palette (dark): primary purple, secondary teal, accent coral.
_BISS_DARK = {"magenta": "#9333ea", "purple": "#9333ea", "cyan": "#2dd4bf", "teal": "#2dd4bf", "red": "#f43f5e",
              "green": "#34d399", "yellow": "#fbbf24", "blue": "#38bdf8"}
_BISS_LIGHT = {"magenta": "#7e22ce", "purple": "#7e22ce", "cyan": "#0d9488", "teal": "#0d9488", "red": "#e11d48",
               "green": "#059669", "yellow": "#b45309", "blue": "#0369a1"}


@dataclass
class Theme:
    accent: str  # rich colour for the harness accent
    ok: str = "green"
    warn: str = "yellow"
    error: str = "red"
    muted: str = "dim"
    command: str = ""  # input highlighting
    mention: str = "cyan"
    shell: str = "yellow"


def make_theme(name: str, accent: str) -> Theme:
    base = accent.split()[-1]
    if name in ("bissbert", "bissbert-light"):
        pal = _BISS_DARK if name == "bissbert" else _BISS_LIGHT
        acc = pal.get(base, pal["magenta"])
        return Theme(accent=acc, ok=pal["green"], warn=pal["yellow"], error=pal["red"],
                     muted="#94a3b8" if name == "bissbert" else "#475569",
                     command=acc, mention=pal["teal"], shell=pal["yellow"])
    if name == "mono":
        return Theme(accent="bold", ok="bold", warn="bold", error="bold reverse", command="bold", mention="underline",
                     shell="bold")
    return Theme(accent=accent, command=accent)


_PT_NAMES = {"magenta": "ansimagenta", "cyan": "ansicyan", "green": "ansigreen", "red": "ansired",
             "yellow": "ansiyellow", "blue": "ansiblue", "white": "ansiwhite"}


def pt_colour(rich_colour: str) -> str:
    """Translate a rich colour (name or #hex, optionally with 'bold') to a prompt_toolkit fg."""
    word = (rich_colour or "white").split()[-1]
    if word.startswith("#"):
        return word
    return _PT_NAMES.get(word, "ansiwhite")


def pt_style(rich_colour: str) -> str:
    parts = (rich_colour or "").split()
    style = [f"fg:{pt_colour(rich_colour)}"] if parts and parts[-1] not in ("bold", "dim", "underline", "reverse") else []
    style += [p for p in parts if p in ("bold", "underline", "reverse")]
    return " ".join(style)
