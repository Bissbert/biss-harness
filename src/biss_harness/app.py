"""REPL, slash commands and command-line entry shared by all harnesses."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Callable

from rich.text import Text

from .agent import Agent
from .checkpoints import Checkpoints
from .commands import EFFORTS, MODES, SANDBOXES, Builtins, latest_for_cwd, list_sessions
from .config import CONFIG_DIR, Config, child_env
from .extensions import HookResult, Hooks, load_user_commands
from .profile import Command, Profile
from .sanitize import clean, truncate
from .settings import Settings, load_project_allow, save_project_allow
from .tui import notify
from .tui.lexer import InputLexer
from .tui.status import Health
from .tui.theme import make_theme
from .ui import PrintUI, TerminalUI

__all__ = ["App", "run", "build_parser", "EFFORTS", "MODES", "SANDBOXES"]


def _expand_mentions(agent: Agent, text: str) -> str:
    """@path attaches a file (text) to the message, like an agentic CLI."""
    blocks = []
    for m in re.finditer(r"(?<!\S)@(\S+)", text):
        p = agent.ctx().resolve(m.group(1))
        if p.is_file():
            try:
                body = p.read_text(errors="replace")
            except OSError:
                continue
            body, cut = truncate(clean(body), 20000)
            blocks.append(f'<file path="{p}"{" truncated=\"true\"" if cut else ""}>\n{body}\n</file>')
            agent.read_files.add(str(p))
        elif p.is_dir():
            listing = "\n".join(sorted(x.name + ("/" if x.is_dir() else "") for x in p.iterdir())[:200])
            blocks.append(f'<directory path="{p}">\n{listing}\n</directory>')
    return text + ("\n\n" + "\n\n".join(blocks) if blocks else "")


class App:
    def __init__(self, agent: Agent, ui: TerminalUI, settings: Settings | None = None):
        self.agent = agent
        self.ui = ui
        self.settings = settings or getattr(ui, "settings", None) or Settings()
        self.cmds: dict[str, Command] = {}
        self.next_default = ""  # text put back into the input box (type-ahead, /rewind)
        self.queued: list[str] = []  # whole lines typed while the model worked
        self._turn_t0 = 0.0
        builtin = Builtins(self).commands()
        own = list(agent.profile.commands)
        names = {c.name for c in builtin} | {c.name for c in own}
        user = [Command(u.name, u.description, self._user_runner(u), usage="[text]", category="your commands")
                for u in load_user_commands(agent.profile.name, agent.cwd) if u.name not in names]
        for c in builtin + own + user:
            self.cmds["/" + c.name] = c
        for c in builtin + own:
            for alias in c.aliases:
                self.cmds.setdefault("/" + alias, c)
        agent.commands = self.cmds
        self.herdr = notify.Herdr(f"b{agent.profile.name}", enabled=self.settings.herdr)
        self.hooks = Hooks(self.settings.hooks, lambda: self.agent.cwd, self._show_hook)
        self._subscribe()

    # ------------------------------------------------------------ wiring

    def _user_runner(self, ucmd):
        return lambda a, s: self.send(ucmd.render(s))

    def _subscribe(self) -> None:
        ev = self.agent.events
        ev.on("turn_start", lambda **_: self._on_turn_start())
        ev.on("turn_end", lambda seconds, interrupted, **_: self._on_turn_end(seconds, interrupted))
        ev.on("confirm", lambda **_: self._on_confirm())
        ev.on("confirm_done", lambda **_: self.herdr.report("working"))
        ev.on("allow_saved", lambda key, **_: save_project_allow(self.agent.cwd, key))
        self.hooks.attach(ev)

    def _on_turn_start(self) -> None:
        self._turn_t0 = time.monotonic()
        self.herdr.report("working")
        self.update_title(working=True)

    def _on_turn_end(self, seconds: float, interrupted: bool) -> None:
        self.herdr.report("idle")
        self.update_title()
        if self.settings.show_turn_stats and not isinstance(self.ui, PrintUI):
            last = self.agent.stats["turns"][-1] if self.agent.stats["turns"] else {}
            steps = last.get("steps", 0)
            self.ui.console.print(Text(f"✻ {'stopped after' if interrupted else 'done in'} {_dur(seconds)} · "
                                       f"{steps} step{'s' if steps != 1 else ''}", style="dim"))
        if not interrupted and seconds >= self.settings.notify_after:
            notify.notify(self.settings.notify, f"b{self.agent.profile.name}", "finished, waiting for you")

    def _on_confirm(self) -> None:
        self.herdr.report("blocked")
        if time.monotonic() - self._turn_t0 >= self.settings.notify_after:
            notify.notify(self.settings.notify, f"b{self.agent.profile.name}", "needs your approval")

    def _show_hook(self, res: HookResult) -> None:
        style = "dim" if res.code == 0 else "yellow"
        head = f"hook `{res.command[:60]}`" + ("" if res.code == 0 else f" exited {res.code}")
        self.ui.console.print(Text(f"  ↳ {head}", style=style))
        for line in res.output.splitlines()[:8]:
            self.ui.console.print(Text(f"     {line[:200]}", style=style))

    def update_title(self, working: bool = False) -> None:
        if self.settings.terminal_title and not isinstance(self.ui, PrintUI):
            mark = "* " if working else ""
            notify.set_title(f"{mark}b{self.agent.profile.name} · {self.agent.title or 'new session'}")

    def apply_theme(self, name: str) -> None:
        ui = self.ui
        ui.settings.theme = name
        ui.theme = make_theme(name, self.agent.profile.accent)
        ui.accent = ui.theme.accent
        if ui.session is not None:
            ui.session.style = ui._pt_styles()
            ui.session.lexer = InputLexer(lambda: self.cmds, ui._lex_styles())

    def load_session(self, path: Path) -> None:
        a = self.agent
        a.session_dir = path.parent
        a.session_id = path.parent.name
        a.load(path)
        if a.checkpoints is not None:
            a.checkpoints = Checkpoints(a.session_dir)
        self.update_title()
        self.ui.info(f"resumed {a.session_id}: {a.title or '(untitled)'} · {len(a.turn_starts)} turns")

    def resume_latest(self) -> None:
        a = self.agent
        for m in list_sessions(a.profile.name, 50):
            if m["path"].parent != a.session_dir:
                self.load_session(m["path"])
                return
        self.ui.warn("no session found")

    def cycle_mode(self) -> None:
        a = self.agent
        a.permission_mode = MODES[(MODES.index(a.permission_mode) + 1) % len(MODES)] \
            if a.permission_mode in MODES else MODES[0]
        self.ui.flash(f"permission mode: {a.permission_mode}", 2.5)

    def edit_last_text(self) -> str:
        a = self.agent
        return a.turn_text(len(a.turn_starts) - 1) if a.turn_starts else ""

    # ------------------------------------------------------------ input handling

    def handle(self, line: str) -> None:
        a = self.agent
        if line.startswith("/") and not line.startswith("//"):
            name, _, rest = line.partition(" ")
            cmd = self.cmds.get(name)
            if not cmd:
                close = [n for n in self.cmds if n.startswith(name[:3])][:3]
                self.ui.warn(f"unknown command {name}" + (f"; did you mean {', '.join(close)}?" if close
                                                          else "; /help lists them"))
                return
            cmd.run(a, rest.strip())
            return
        if line.startswith("!!"):
            self._shell(line[2:].strip(), share=False)
            return
        if line.startswith("!"):
            self._shell(line[1:].strip(), share=True)
            return
        self.send(line)

    def _shell(self, cmd: str, share: bool) -> None:
        a = self.agent
        if not cmd:
            return
        proc = subprocess.run(["/bin/bash", "-c", cmd], cwd=a.cwd, capture_output=True, text=True, errors="replace",
                              env=child_env())
        out = (proc.stdout + proc.stderr).rstrip()
        self.ui.console.print(Text(out[-4000:] or "(no output)", style="dim"))
        if share:
            body, _ = truncate(clean(out), a.cfg.tool_output_chars)
            a.messages.append({"role": "user", "content": f"[I ran `{cmd}` myself, exit {proc.returncode}]\n{body}"})
        elif proc.returncode:
            self.ui.info(f"exit {proc.returncode} (not shared with the model)")

    def send(self, text: str) -> None:
        """Run one model turn, letting the user type ahead and press Esc meanwhile."""
        a = self.agent
        ta = None if isinstance(self.ui, PrintUI) else self.ui.typeahead
        stopped: list[bool] = []
        dialogs = getattr(self.ui, "dialogs", 0)
        def on_end(interrupted=False, **_):
            stopped.append(bool(interrupted))
        a.events.on("turn_end", on_end)
        if ta is not None:
            ta.start()
        try:
            a.turn(_expand_mentions(a, text))
        finally:
            a.events.off("turn_end", on_end)
            if ta is not None:
                lines, partial = ta.stop()
                asked = getattr(self.ui, "dialogs", 0) != dialogs
                if any(stopped) or not stopped or asked:
                    # Esc means stop, and lines typed before a question may have been meant as its
                    # answer: either way they come back for review instead of being sent
                    lines = [*self.queued, *lines]
                    self.queued.clear()
                    self.next_default = "\n".join([*lines, partial] if partial else lines)
                    if lines:
                        self.ui.info("your queued message is back in the prompt (Enter sends it)")
                else:
                    self.queued.extend(lines)
                    if partial:
                        self.next_default = partial

    def repl(self) -> None:
        self.ui.on_cycle_mode = self.cycle_mode
        self.ui.on_edit_last = self.edit_last_text
        self.hooks.fire("session_start")
        self.update_title()
        while True:
            if self.queued:
                line = self.queued.pop(0).strip()
                self.ui.console.print(Text("❯ ", style=f"bold {self.ui.accent}"), Text(line, style="dim"))
            else:
                self.herdr.report("idle")
                default, self.next_default = self.next_default, ""
                try:
                    line = self.ui.read_input(default=default).strip()
                except KeyboardInterrupt:
                    continue
                except EOFError:
                    break
                if self.ui.edit_last_requested:
                    self.ui.edit_last_requested = False
                    if line and self.agent.turn_starts:
                        self.agent.rewind(len(self.agent.turn_starts) - 1)
                        self.ui.info("previous turn replaced")
            if not line:
                continue
            try:
                self.handle(line)
            except EOFError:
                break
            except KeyboardInterrupt:
                self.ui.warn("interrupted")
        self.close()

    def close(self) -> None:
        self.agent.jobs.kill_all()
        self.agent.save()
        self.hooks.fire("session_end")
        self.herdr.release()
        if self.settings.terminal_title and not isinstance(self.ui, PrintUI):
            notify.set_title("")
        self.ui.info(f"session saved: {self.agent.session_dir}  (resume: b{self.agent.profile.name} --resume "
                     f"{self.agent.session_id})")


def _dur(secs: float) -> str:
    return f"{secs:.0f}s" if secs < 90 else f"{int(secs // 60)}m {int(secs % 60)}s"


def build_parser(profile: Profile) -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog=f"b{profile.name}", description=profile.title)
    ap.add_argument("prompt", nargs="*", help="initial prompt (interactive) or task (with -p)")
    ap.add_argument("-p", "--print", action="store_true", help="non-interactive: run the task, print the answer, exit")
    ap.add_argument("-C", "--cwd", default=".", help="working directory")
    ap.add_argument("--effort", choices=EFFORTS, help="reasoning effort")
    ap.add_argument("--mode", choices=MODES, help="permission mode")
    ap.add_argument("--sandbox", choices=SANDBOXES, help="shell sandbox")
    ap.add_argument("--model", help="model name on the server")
    ap.add_argument("--base-url", help="OpenAI-compatible server URL")
    ap.add_argument("--resume", nargs="?", const="", default=None, help="resume latest (or given) session")
    ap.add_argument("-c", "--continue", dest="cont", action="store_true",
                    help="continue the latest session started in this directory")
    ap.add_argument("--max-steps", type=int, help="tool-call steps per turn")
    ap.add_argument("--json", action="store_true", help="with -p: print a JSON result")
    extra = getattr(profile, "add_args", None)
    if extra:
        extra(ap)
    return ap


def run(profile_factory: Callable[[], Profile], argv: list[str] | None = None) -> None:
    profile = profile_factory()
    args = build_parser(profile).parse_args(argv)

    cfg = Config.load(profile.name)
    cfg.effort = args.effort or (cfg.effort if cfg.effort != "low" else profile.default_effort)
    cfg.permission_mode = args.mode or cfg.permission_mode
    cfg.sandbox = args.sandbox or profile.default_sandbox
    if args.model:
        cfg.model = args.model
    if args.base_url:
        cfg.base_url = args.base_url
    if args.max_steps:
        cfg.max_steps = args.max_steps

    cwd = Path(args.cwd).expanduser().resolve()
    settings = Settings.load(profile.name, cwd)
    if args.print:
        ui: TerminalUI = PrintUI(profile.name, profile.accent, quiet=args.json)
    else:
        ui = TerminalUI(profile.name, profile.accent, settings=settings)
    agent = Agent(cfg, profile, ui, cwd)
    ui.agent = agent
    agent.cli_args = args
    if not args.print:
        agent.always |= set(load_project_allow(cwd))
    if getattr(profile, "apply_args", None):
        profile.apply_args(agent, args)
    app = App(agent, ui, settings)

    try:
        models = agent.llm.ping()
    except Exception as exc:
        ui.warn(f"model server not reachable at {cfg.base_url} ({exc}). Start it and retry, or set base_url "
                f"in {CONFIG_DIR / 'config.toml'}.")
        sys.exit(2)
    if not cfg.model:
        if not models:
            ui.warn(f"the server at {cfg.base_url} offers no models; set `model` in {CONFIG_DIR / 'config.toml'}")
            sys.exit(2)
        cfg.model = models[0]
        if not args.print:
            ui.info(f"model: {cfg.model} (the server's first; set `model` in {CONFIG_DIR / 'config.toml'} to choose)")
    elif cfg.model not in models and models:
        ui.warn(f"model {cfg.model} not served; available: {', '.join(models)}")

    if args.cont:
        found = latest_for_cwd(profile.name, cwd, exclude=agent.session_dir)
        if found:
            app.load_session(found)
        else:
            ui.info("no earlier session in this directory; starting a new one")
    elif args.resume:
        app.cmds["/resume"].run(agent, args.resume)
    elif args.resume is not None:
        app.resume_latest()

    prompt = " ".join(args.prompt).strip()
    if args.print:
        if not prompt and not sys.stdin.isatty():
            prompt = sys.stdin.read()
        answer = agent.turn(_expand_mentions(agent, prompt))
        if args.json:
            print(json.dumps({"answer": answer, "session": str(agent.session_dir), "state": agent.state,
                              "steps": agent.steps_total, "prompt_tokens": agent.total_prompt,
                              "completion_tokens": agent.total_completion, "error": agent.last_error}, default=str))
        else:
            print(answer)
        agent.jobs.kill_all()
        return

    if settings.health_check:
        health = Health(cfg.base_url, cfg.api_key, on_change=lambda ok: setattr(ui, "server_ok", ok),
                        paused=lambda: agent.busy)
        health.ok = True
        health.start()
    ui.banner(profile.title, [
        f"model  {cfg.model}",
        f"cwd    {cwd}",
        f"mode   {agent.permission_mode} · sandbox {agent.sandbox_mode} · effort {agent.effort}",
        "/help commands · Tab completes · @file attaches · !cmd shell · Esc stops · /keys shortcuts",
    ])
    for msg in settings.warnings:
        ui.warn(f"settings: {msg}")
    if prompt:
        app.handle(prompt)
    app.repl()
