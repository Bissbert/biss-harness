"""Terminal UI: rich rendering + prompt_toolkit input, in the style of an agentic coding CLI.

Everything here is presentation and input handling; none of it changes what the model sees.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any, Callable

from prompt_toolkit import PromptSession
from prompt_toolkit.application import run_in_terminal
from prompt_toolkit.auto_suggest import AutoSuggestFromHistory
from prompt_toolkit.completion import ThreadedCompleter
from prompt_toolkit.filters import has_completions
from prompt_toolkit.formatted_text import HTML
from prompt_toolkit.history import FileHistory, InMemoryHistory
from prompt_toolkit.key_binding import KeyBindings
from prompt_toolkit.keys import Keys
from prompt_toolkit.styles import Style
from rich.console import Console, Group
from rich.live import Live
from rich.markdown import Markdown
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table
from rich.text import Text

from . import config as _config
from .agent import Decision
from .llm import Completion, StreamEvent, ToolCall
from .settings import Settings
from .tools.base import ToolResult
from .tui.completion import PromptCompleter
from .tui.lexer import InputLexer
from .tui.paste import PasteStore
from .tui.render import file_link, split_diff
from .tui.status import GitBranch
from .tui.theme import make_theme, pt_colour, pt_style
from .tui.typeahead import TypeAhead

DEFAULT_KEYS = {"expand": "c-o", "cycle_mode": "s-tab", "edit_last": "escape escape", "newline": "c-j"}
PATH_TOOLS = ("read_file", "write_file", "edit_file", "view_image")


class TerminalUI:
    def __init__(self, profile_name: str, accent: str, interactive: bool = True, settings: Settings | None = None,
                 pt_input=None, pt_output=None):
        self.console = Console(highlight=False)
        self.settings = settings or Settings()
        self.theme = make_theme(self.settings.theme, accent)
        self.accent = self.theme.accent
        self.profile_name = profile_name
        self.show_thinking = False
        self.agent: Any = None
        self._live: Live | None = None
        self._buf = ""
        self._think = ""
        self._t0 = 0.0
        self._tool_names: list[str] = []
        self.outputs: list[tuple[str, str, str]] = []  # (tool, arguments, full text) for /expand and Ctrl-O
        self.last_answer = ""
        self.last_tok_s = 0.0
        self.hint = ""  # one-off message shown in the status line
        self._hint_until = 0.0
        self.server_ok: bool | None = None
        self.git = GitBranch()
        self.pastes = PasteStore(self.settings.paste_collapse_lines)
        self.typeahead = TypeAhead()
        self.dialogs = 0  # approvals and questions shown; queued type-ahead is held back after one
        self.edit_last_requested = False
        self.on_cycle_mode: Callable[[], None] | None = None
        self.on_edit_last: Callable[[], str] | None = None
        self._last_ctrl_c = 0.0
        self.session: PromptSession | None = None
        self.completer: PromptCompleter | None = None
        if interactive:
            hist_path = _config.DATA_DIR / f"history-{profile_name}"
            try:
                hist_path.parent.mkdir(parents=True, exist_ok=True)
                history: Any = FileHistory(str(hist_path))
            except OSError:
                history = InMemoryHistory()
            self.completer = PromptCompleter(lambda: self.agent)
            self.session = PromptSession(
                history=history, key_bindings=self._keys(), multiline=False, enable_history_search=False,
                auto_suggest=AutoSuggestFromHistory(), completer=ThreadedCompleter(self.completer),
                complete_while_typing=True, enable_open_in_editor=True, vi_mode=bool(self.settings.vi_mode),
                lexer=InputLexer(lambda: getattr(self.agent, "commands", {}), self._lex_styles()),
                style=self._pt_styles(), input=pt_input, output=pt_output, reserve_space_for_menu=8,
            )

    # ------------------------------------------------------------ prompt setup

    def _lex_styles(self) -> dict[str, str]:
        t = self.theme
        return {"command": pt_style(t.command or t.accent) or "bold", "bad": "fg:ansired",
                "mention": pt_style(t.mention), "shell": pt_style(t.shell), "paste": "fg:ansibrightblack italic"}

    def _pt_styles(self) -> Style:
        acc = pt_colour(self.accent)
        current = f"bg:{acc} fg:#ffffff bold" if acc.startswith("#") else "reverse bold"
        return Style.from_dict({
            "completion-menu.completion": "bg:#262626 fg:#d0d0d0",
            "completion-menu.completion.current": current,
            "completion-menu.meta.completion": "bg:#1c1c1c fg:#8a8a8a",
            "completion-menu.meta.completion.current": "bg:#303030 fg:#d0d0d0",
            "auto-suggestion": "fg:#5f5f5f",
            "bottom-toolbar": "noreverse bg:default fg:#8a8a8a",
        })

    def _keys(self) -> KeyBindings:
        kb = KeyBindings()
        keys = {**DEFAULT_KEYS, **{k: str(v) for k, v in self.settings.keys.items()}}
        if self.settings.vi_mode:
            keys["edit_last"] = keys.get("edit_last") if "edit_last" in self.settings.keys else ""

        def bind(action: str, **kw):
            spec = keys.get(action, "")
            if not spec:
                return lambda f: f
            try:
                return kb.add(*spec.split(), **kw)
            except ValueError:
                self.hint = f"settings: unknown key {spec!r} for {action}"
                self._hint_until = time.monotonic() + 30
                return lambda f: f

        @kb.add("escape", "enter")
        def _(event):
            event.current_buffer.insert_text("\n")

        @bind("newline")
        def _(event):
            event.current_buffer.insert_text("\n")

        @bind("cycle_mode", filter=~has_completions)
        def _(event):
            if self.on_cycle_mode:
                self.on_cycle_mode()
            event.app.invalidate()

        @kb.add("c-c")
        def _(event):
            buf = event.current_buffer
            if buf.text:
                buf.reset()
                self.edit_last_requested = False
                return
            now = time.monotonic()
            if now - self._last_ctrl_c < 2.0:
                event.app.exit(exception=EOFError())
                return
            self._last_ctrl_c = now
            self.flash("press Ctrl-C again to exit")
            event.app.invalidate()

        @bind("edit_last")
        def _(event):
            buf = event.current_buffer
            if buf.text or not self.on_edit_last:
                return
            text = self.on_edit_last()
            if text:
                self.edit_last_requested = True
                buf.text = text
                buf.cursor_position = len(text)
                self.flash("editing your last message: Enter resends it in place of the old turn · Ctrl-C cancels", 8)

        @bind("expand")
        def _(event):
            if self.outputs:
                run_in_terminal(lambda: self.page_output(len(self.outputs)))

        @kb.add(Keys.BracketedPaste)
        def _(event):
            data = event.data.replace("\r\n", "\n").replace("\r", "\n")
            event.current_buffer.insert_text(self.pastes.add(data))

        return kb

    def flash(self, text: str, seconds: float = 4.0) -> None:
        self.hint = text
        self._hint_until = time.monotonic() + seconds

    def toolbar(self):
        a = self.agent
        if a is None:
            return ""
        if self.hint and time.monotonic() < self._hint_until:
            return HTML(f" <style fg='ansiyellow'>{_esc(self.hint)}</style>")
        used = a.last_prompt_tokens
        win = max(1, a.cfg.context_window)
        pct = used * 100 // win
        colour = "ansigreen" if pct < 50 else "ansiyellow" if pct < 72 else "ansired"
        filled = min(10, pct // 10)
        bar = "▰" * filled + "▱" * (10 - filled)
        parts = [f"<b>{_esc(self.profile_name)}</b>", f"effort <b>{_esc(a.effort)}</b>",
                 f"<b>{_esc(a.permission_mode)}</b> <style fg='#5f5f5f'>(⇧⇥)</style>", f"sandbox {_esc(a.sandbox_mode)}",
                 f"<style fg='{colour}'>{bar} {used / 1000:.1f}k/{win // 1000}k</style>"]
        if self.last_tok_s:
            parts.append(f"{self.last_tok_s:.0f} tok/s")
        branch = self.git.get(a.cwd)
        loc = _esc(_short(a.cwd)) + (f" <style fg='ansicyan'>⎇ {_esc(branch)}</style>" if branch else "")
        parts.append(loc)
        if self.server_ok is False:
            parts.append("<style fg='ansired'><b>● model server down</b></style>")
        return HTML(" " + " · ".join(parts))

    def read_input(self, default: str = "") -> str:
        acc = pt_colour(self.accent)
        line = self.session.prompt(HTML(f"<style fg='{acc}'><b>❯</b></style> "), bottom_toolbar=self.toolbar,
                                   default=default, refresh_interval=2.0)
        return self.pastes.expand(line)

    def banner(self, title: str, lines: list[str]) -> None:
        body = Text()
        body.append(f"✻ {title}\n", style=f"bold {self.accent}")
        for line in lines:
            body.append(line + "\n", style="dim")
        self.console.print(Panel(body, border_style=self.accent, expand=False))

    # ------------------------------------------------------------ streaming

    def stream_start(self) -> None:
        self._buf = ""
        self._think = ""
        self._tool_names = []
        self._t0 = time.monotonic()
        self._live = Live(self._render_live(), console=self.console, refresh_per_second=8, transient=True)
        self._live.start()

    def on_event(self, ev: StreamEvent) -> None:
        if ev.kind == "reasoning":
            self._think += ev.text
        elif ev.kind == "content":
            self._buf += ev.text
        elif ev.kind == "tool":
            self._tool_names.append(ev.text)
        if self._live:
            self._live.update(self._render_live())

    def _render_live(self):
        h = max(6, self.console.size.height - 7)
        parts: list[Any] = []
        elapsed = time.monotonic() - self._t0
        hint = "esc to stop" if self.typeahead.active else "ctrl+c to stop"
        if self._think and not self._buf:
            if self.show_thinking:
                tail = "\n".join(self._think.splitlines()[-(h - 2):])
                parts.append(Text(tail, style="dim italic"))
            parts.append(Text(f"✻ thinking… {elapsed:.0f}s · {len(self._think)} chars · {hint}", style=self.accent))
        elif not self._buf:
            parts.append(Text(f"✻ working… {elapsed:.0f}s · {hint}", style=self.accent))
        if self._buf:
            tail = "\n".join(self._buf.splitlines()[-h:])
            parts.append(Markdown(tail))
        if self._tool_names:
            parts.append(Text(f"  preparing {', '.join(self._tool_names)}…", style="dim"))
        queued = self.typeahead.preview()
        if queued:
            parts.append(Text(f"  ⌨ next: {queued[-120:]}", style="dim italic"))
        return Group(*parts)

    def _stop_live(self) -> None:
        if self._live:
            self._live.stop()
            self._live = None

    def assistant_done(self, comp: Completion) -> None:
        self._stop_live()
        if comp.reasoning:
            if self.show_thinking:
                self.console.print(Text(comp.reasoning.strip(), style="dim italic"))
            else:
                self.console.print(Text(f"✻ thought for {_secs_for(comp)}", style="dim"))
        if comp.content.strip():
            self.last_answer = comp.content.strip()
            # the marker gets its own column so the answer wraps inside the terminal width
            grid = Table.grid()
            grid.add_column(width=2, no_wrap=True)
            grid.add_column(ratio=1)
            grid.add_row(Text("⏺ ", style="bold white"), Markdown(comp.content.strip()))
            self.console.print(grid)
        if comp.completion_tokens and comp.seconds:
            self.last_tok_s = comp.tok_per_s
        stats = f"{comp.completion_tokens} tok · {comp.tok_per_s:.0f} tok/s"
        if comp.prompt_tokens:
            stats += f" · prompt {comp.prompt_tokens} ({comp.cached_tokens} cached)"
        if comp.finish_reason == "length":
            stats += " · cut off at max tokens"
        self.console.print(Text(stats, style="dim"), justify="right")

    # ------------------------------------------------------------ tools

    def _path_text(self, call: ToolCall, desc: str) -> Text:
        path = call.arguments.get("path") if call.name in PATH_TOOLS else None
        if path and self.agent is not None and self.settings.link_scheme != "off":
            try:
                full = self.agent.ctx().resolve(str(path))
                offset = call.arguments.get("offset")
                url = file_link(full, self.settings.link_scheme, offset if isinstance(offset, int) else None)
                if url:
                    return Text(desc, style=f"link {url}")
            except Exception:
                pass
        return Text(desc)

    def tool_start(self, call: ToolCall, desc: str) -> None:
        self._stop_live()
        label = Text()
        label.append("⏺ ", style=f"bold {self.accent}")
        label.append(call.name, style="bold")
        short = desc.replace("\n", " ⏎ ")
        if len(short) > 160:
            short = short[:157] + "…"
        label.append("(")
        label.append_text(self._path_text(call, short))
        label.append(")")
        self.console.print(label)

    def tool_done(self, call: ToolCall, result: ToolResult) -> None:
        style = "red" if result.is_error else "dim"
        text = result.text.rstrip()
        self.outputs.append((call.name, json.dumps(call.arguments, ensure_ascii=False)[:200], text))
        n = len(self.outputs)
        if call.name == "edit_file" and not result.is_error and "\n---" in text:
            first, _, diff = text.partition("\n")
            self.console.print(Text(f"  ⎿  {first}", style="dim"))
            self.render_diff(diff)
            return
        if call.name == "todo":
            return
        summary = result.summary or (text.splitlines()[0] if text else "(empty)")
        self.console.print(Text(f"  ⎿  {summary}"[:220], style=style))
        lines = [ln for ln in text.splitlines() if ln.strip()]
        body = lines[1:] if lines and not result.summary else lines
        shown = 0
        if result.is_error or call.name == "bash":
            limit = self.settings.tool_lines if not result.is_error else 4
            for ln in body[:limit]:
                self.console.print(Text(f"     {ln[:200]}", style=style))
            shown = min(len(body), limit)
        hidden = len(body) - shown
        if hidden > 0:
            self.console.print(Text(f"     … +{hidden} lines (ctrl+o or /expand {n})", style="dim italic"))

    def render_diff(self, diff: str) -> None:
        if self.settings.diff_style == "split" and self.console.size.width >= 100:
            self.console.print(split_diff(diff[:6000], self.console.size.width))
        else:
            self.console.print(Syntax(diff[:2500], "diff", theme="ansi_dark", background_color="default"))

    def page_output(self, n: int) -> None:
        if not 1 <= n <= len(self.outputs):
            self.warn(f"no output #{n}; there are {len(self.outputs)}")
            return
        name, args, text = self.outputs[n - 1]
        with self.console.pager(styles=False):
            self.console.print(f"#{n} {name} {args}\n\n{text}", markup=False, highlight=False)

    def show_plan(self, items: list[dict[str, str]]) -> None:
        self._stop_live()
        marks = {"done": ("✔", "green"), "in_progress": ("▶", self.accent), "pending": ("☐", "dim")}
        for item in items:
            mark, style = marks.get(item.get("status", "pending"), ("☐", "dim"))
            txt = Text(f"  {mark} {item.get('text', '')}", style=style)
            if item.get("status") == "done":
                txt.stylize("strike")
            self.console.print(txt)

    # ------------------------------------------------------------ interaction

    def _prompt(self, message, default: str = "", flush: bool = False) -> str:
        with self.typeahead.paused():
            if flush:  # keys typed before the dialog was on screen must not answer it
                _flush_input()
            return self.session.prompt(message, bottom_toolbar=None, completer=None, auto_suggest=None,
                                       lexer=None, default=default)

    def confirm(self, action: str, detail: str = "", always_key: str | None = None, prefix: str = "",
                preview: str = "", **_: Any) -> Decision:
        self._stop_live()
        is_bash = always_key == "bash"
        body: Any = Syntax(detail, "bash", theme="ansi_dark", background_color="default", word_wrap=True) \
            if is_bash or action.startswith(("bash", "network")) or "run command" in action else Text(detail)
        self.console.print(Panel(body, title=f"[bold]allow {action}?[/]", border_style="yellow", expand=False))
        if preview:
            self.render_diff(preview)
        opts = ["[y]es", "[n]o"]
        if always_key:
            opts.append("[a]ll commands this session" if is_bash else "[a]lways this session")
        if is_bash and prefix:
            opts += [f"[p] `{prefix} …` this session", "[P] … in this project"]
        elif always_key and not is_bash:
            opts.append("[A] always in this project")
        self.dialogs += 1
        if is_bash:
            opts.append("[e]dit")
        opts.append("or type instructions")
        question = HTML(f"<ansiyellow>  {_esc(' · '.join(opts))}: </ansiyellow>")
        ans, first = "", True
        while not ans:  # Enter alone never approves: a stray keypress must not run anything
            try:
                ans = self._prompt(question, flush=first).strip()
            except (EOFError, KeyboardInterrupt):
                return Decision(False, feedback="user cancelled")
            first = False
        low = ans.lower()
        if low in ("y", "yes"):
            return Decision(True)
        if low in ("n", "no"):
            return Decision(False)
        if always_key and ans in ("a", "always"):
            return Decision(True, always=True)
        if always_key and not is_bash and ans == "A":
            return Decision(True, always=True, project=True)
        if is_bash and prefix and ans in ("p", "P"):
            return Decision(True, prefix=prefix, project=ans == "P")
        if is_bash and low in ("e", "edit"):
            try:
                new = self._prompt(HTML("<ansiyellow>  command: </ansiyellow>"), default=detail).strip()
            except (EOFError, KeyboardInterrupt):
                return Decision(False, feedback="user cancelled")
            if not new:
                return Decision(False, feedback="user cancelled")
            return Decision(True, args={"command": new}) if new != detail else Decision(True)
        return Decision(False, feedback=ans)

    def ask(self, question: str) -> str:
        self._stop_live()
        self.console.print(Panel(Markdown(question), title="[bold]question[/]", border_style=self.accent, expand=False))
        try:
            self.dialogs += 1
            return self._prompt(HTML("<b>  answer: </b>"), flush=True).strip()
        except (EOFError, KeyboardInterrupt):
            return ""

    def info(self, text: str) -> None:
        self._stop_live()
        self.console.print(Text(f"  {text}", style="dim"))

    def warn(self, text: str) -> None:
        self._stop_live()
        self.console.print(Text(f"  ⚠ {text}", style="yellow"))

    def markdown(self, text: str) -> None:
        self.console.print(Markdown(text))


class PrintUI(TerminalUI):
    """Non-interactive (-p) mode: streams to stderr-ish minimal output, refuses confirmations."""

    def __init__(self, profile_name: str, accent: str, quiet: bool = False):
        super().__init__(profile_name, accent, interactive=False)
        self.quiet = quiet
        if quiet:
            self.console = Console(stderr=True, quiet=True)
        else:
            self.console = Console(stderr=True, highlight=False)

    def confirm(self, action: str, detail: str = "", **_: Any) -> Decision:
        self.warn(f"denied (non-interactive): {action}: {detail[:120]}")
        return Decision(False, feedback="this needs user approval, which a non-interactive run cannot give; reach the goal another way (e.g. a read-only or in-workdir command) or list it as a step for the user in your final answer")

    def ask(self, question: str) -> str:
        return ""

    def warn(self, text: str) -> None:
        if self.quiet:  # --json: keep stdout clean but still surface problems
            print(f"warning: {text}", file=sys.stderr)
        else:
            super().warn(text)


def _flush_input() -> None:
    try:
        if sys.stdin.isatty():
            import termios
            termios.tcflush(sys.stdin.fileno(), termios.TCIFLUSH)
    except (OSError, ValueError, ImportError):
        pass


def _esc(s: Any) -> str:
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _short(p: Path) -> str:
    s = str(p)
    home = str(Path.home())
    return "~" + s[len(home):] if s.startswith(home) else s


def _secs_for(comp: Completion) -> str:
    return f"{comp.seconds:.1f}s"


def _pt_colour(rich_colour: str) -> str:  # kept for older imports
    return pt_colour(rich_colour)


def pretty_args(args: dict[str, Any]) -> str:
    return json.dumps(args, ensure_ascii=False)[:300]
