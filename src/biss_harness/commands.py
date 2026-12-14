"""Built-in slash commands shared by every harness.

Each one is a declarative `Command`, so /help, completion and the docs come from the same
definition. None of them sends anything to the model unless it says so (/compact, /undo's note).
"""

from __future__ import annotations

import io
import json
import os
import shutil
import signal
import sys
import time
import tomllib
import uuid
from pathlib import Path
from typing import TYPE_CHECKING, Any

from rich.console import Console
from rich.markdown import Markdown
from rich.table import Table
from rich.text import Text

from . import config as _config
from .profile import Command
from .settings import DIFF_STYLES, THEMES, load_project_allow, remove_project_allow
from .tui.completion import complete_dirs
from .tui.render import code_blocks, copy_to_clipboard

if TYPE_CHECKING:
    from .agent import Agent
    from .app import App

EFFORTS = ("off", "low", "high", "xhigh")
MODES = ("ask", "auto-edit", "auto", "yolo")
SANDBOXES = ("off", "workdir", "no-network")
CATEGORIES = ("session", "model & permissions", "context", "files & output", "info")


# ------------------------------------------------------------------ sessions on disk

_meta_cache: dict[Path, tuple[float, dict[str, Any]]] = {}


def session_meta(path: Path) -> dict[str, Any]:
    """Title, cwd, turn count and time of a saved session (cached by mtime)."""
    mtime = path.stat().st_mtime
    hit = _meta_cache.get(path)
    if hit and hit[0] == mtime:
        return hit[1]
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        data = {}
    msgs = data.get("messages", [])
    title = data.get("title") or next((m["content"] for m in msgs if m.get("role") == "user"
                                       and isinstance(m.get("content"), str)), "")
    meta = {"id": path.parent.name, "title": " ".join(str(title).split())[:70], "cwd": data.get("cwd", ""),
            "turns": len(data.get("turn_starts") or []), "messages": len(msgs), "mtime": mtime, "path": path}
    _meta_cache[path] = (mtime, meta)
    return meta


def list_sessions(profile: str, limit: int = 40) -> list[dict[str, Any]]:
    root = _config.DATA_DIR / "sessions" / profile
    paths = sorted(root.glob("*/session.json"), key=lambda p: p.stat().st_mtime, reverse=True)[:limit]
    return [session_meta(p) for p in paths]


def _ago(ts: float) -> str:
    d = time.time() - ts
    for unit, secs in (("d", 86400), ("h", 3600), ("m", 60)):
        if d >= secs:
            return f"{int(d // secs)}{unit} ago"
    return "just now"


def latest_for_cwd(profile: str, cwd: Path, exclude: Path | None = None) -> Path | None:
    for m in list_sessions(profile, 200):
        if m["cwd"] == str(cwd) and m["path"].parent != exclude and m["messages"] > 1:
            return m["path"]
    return None


# ------------------------------------------------------------------ the commands

class Builtins:
    def __init__(self, app: "App"):
        self.app = app
        self.ui = app.ui

    def commands(self) -> list[Command]:
        s, m, c, f, i = CATEGORIES
        return [
            Command("help", "show commands, or details for one", self.help, args=self._cmd_names, usage="[command]",
                    aliases=["?"], category=i),
            Command("clear", "start a fresh conversation (keeps notes and scope)", self.clear, category=s),
            Command("compact", "summarise the conversation to free context", lambda a, x: a.compact(x),
                    usage="[focus]", category=c),
            Command("rewind", "go back to before turn N: chat, files or both", self.rewind, args=self._rewind_args,
                    usage="[N] [both|chat|files]", category=s),
            Command("undo", "revert the last file write (the model is told)", self.undo, category=f),
            Command("resume", "resume a saved session", self.resume, args=self._session_args, usage="[id]",
                    category=s),
            Command("sessions", "list recent sessions", self.sessions, category=s),
            Command("rename", "set this session's title", self.rename, usage="<title>", category=s),
            Command("fork", "save a copy of this session to come back to later", self.fork, category=s),
            Command("export", "write the conversation to Markdown or HTML", self.export, args=["md", "html"],
                    usage="[md|html] [path]", category=s),
            Command("effort", "reasoning effort", self.effort, args=list(EFFORTS), usage="[" + "|".join(EFFORTS) + "]",
                    category=m),
            Command("mode", "permission mode (Shift-Tab cycles)", self.mode, args=list(MODES),
                    usage="[" + "|".join(MODES) + "]", category=m),
            Command("sandbox", "shell sandbox", self.sandbox, args=list(SANDBOXES),
                    usage="[" + "|".join(SANDBOXES) + "]", category=m),
            Command("approvals", "show or forget saved approvals", self.approvals, args=self._approval_args,
                    usage="[rm <key>|clear]", category=m),
            Command("think", "toggle showing the model's reasoning", self.think, category=m),
            Command("context", "what fills the context window", self.context, category=c),
            Command("plan", "show the current plan", self.plan, category=c),
            Command("notes", "show session notes", self.notes, category=c),
            Command("cd", "change working directory", self.cd, args=complete_dirs, usage="<dir>", category=f),
            Command("allow", "add a writable path for the sandbox", self.allow, args=complete_dirs, usage="[dir]",
                    category=f),
            Command("expand", "show a tool output in full (Ctrl-O: the last one)", self.expand,
                    args=self._output_args, usage="[N]", category=f),
            Command("copy", "copy the last answer, or code block N of it", self.copy, args=self._copy_args,
                    usage="[N]", category=f),
            Command("jobs", "background jobs: list, tail or kill", self.jobs, args=self._job_args,
                    usage="[tail|kill N]", category=f),
            Command("tools", "list tools", self.tools, category=i),
            Command("skills", "list playbooks", lambda a, x: self.ui.markdown(a.profile.skill_index() or "no playbooks"),
                    category=i),
            Command("cost", "token usage and speed", self.cost, category=i),
            Command("stats", "per-tool and per-turn statistics", self.stats, category=i),
            Command("time", "how long turns took", self.time, category=i),
            Command("trace", "the last N tool calls from the action log", self.trace, usage="[N]", category=i),
            Command("theme", "switch colours for this session", self.theme, args=list(THEMES),
                    usage="[" + "|".join(THEMES) + "]", category=i),
            Command("diff", "diff style for edits", self.diff_style, args=list(DIFF_STYLES),
                    usage="[" + "|".join(DIFF_STYLES) + "]", category=i, hidden=True),
            Command("doctor", "check the model server, tools and config", self.doctor, category=i),
            Command("keys", "keyboard shortcuts", self.keys, category=i),
            Command("exit", "quit", self.exit, aliases=["quit"], category=s),
        ]

    # ------------------------------------------------------------ argument completion

    def _cmd_names(self, a: "Agent", text: str):
        return [(n.lstrip("/"), c.help) for n, c in sorted(self.app.cmds.items()) if not c.hidden]

    def _session_args(self, a: "Agent", text: str):
        if " " in text.strip():
            return []
        return [(m["id"], f"{m['title'] or '(untitled)'} · {m['turns']} turns · {_ago(m['mtime'])}")
                for m in list_sessions(a.profile.name) if m["path"].parent != a.session_dir]

    def _rewind_args(self, a: "Agent", text: str):
        words = text.split()
        if len(words) >= 1 and (len(words) > 1 or text.endswith(" ")):
            return [("both", "conversation and files"), ("chat", "conversation only"), ("files", "files only")]
        return [(str(n + 1), _one_line(a.turn_text(n), 60)) for n in reversed(range(len(a.turn_starts)))]

    def _output_args(self, a: "Agent", text: str):
        outs = self.ui.outputs
        return [(str(n), f"{name} {args[:60]}") for n, (name, args, _) in reversed(list(enumerate(outs, 1)))][:30]

    def _copy_args(self, a: "Agent", text: str):
        return [(str(n), _one_line(b, 60)) for n, b in enumerate(code_blocks(self.ui.last_answer), 1)]

    def _job_args(self, a: "Agent", text: str):
        words = text.split()
        if not words or (len(words) == 1 and not text.endswith(" ")):
            return [("tail", "show a job's output"), ("kill", "stop a job")]
        return [(str(j), it["command"][:60]) for j, it in a.jobs.items.items()]

    def _approval_args(self, a: "Agent", text: str):
        words = text.split()
        if not words or (len(words) == 1 and not text.endswith(" ")):
            return [("rm", "forget one saved approval"), ("clear", "forget all saved approvals")]
        return [(k, "") for k in sorted(a.always)]

    # ------------------------------------------------------------ session

    def help(self, a: "Agent", arg: str) -> None:
        if arg:
            c = self.app.cmds.get("/" + arg.lstrip("/"))
            if not c:
                self.ui.warn(f"no command /{arg}")
                return
            self.ui.console.print(Text(f"/{c.name} {c.usage}".rstrip(), style=f"bold {self.ui.accent}"))
            self.ui.info(c.help)
            if c.aliases:
                self.ui.info("also: " + ", ".join("/" + x for x in c.aliases))
            choices = [v for v, _ in c.complete(a, "")][:12]
            if choices:
                self.ui.info("values: " + ", ".join(choices))
            return
        groups: dict[str, list[Command]] = {}
        seen = set()
        for c in self.app.cmds.values():
            if c.hidden or id(c) in seen:
                continue
            seen.add(id(c))
            groups.setdefault(c.category or a.profile.name, []).append(c)
        order = [a.profile.name, *CATEGORIES, "your commands"]
        for cat in sorted(groups, key=lambda g: order.index(g) if g in order else 99):
            self.ui.console.print(Text(cat, style="bold"))
            t = Table(show_header=False, box=None, pad_edge=False, padding=(0, 2, 0, 2))
            for c in sorted(groups[cat], key=lambda c: c.name):
                t.add_row(Text(f"/{c.name} {c.usage}".rstrip(), style=self.ui.accent), Text(c.help, style="dim"))
            self.ui.console.print(t)
        self.ui.info("@path attaches a file · !cmd runs a shell command and shares the output with the model · "
                     "!!cmd runs it just for you · /keys for shortcuts")

    def clear(self, a: "Agent", arg: str) -> None:
        a.clear()
        self.ui.info("conversation cleared")

    def rewind(self, a: "Agent", arg: str) -> None:
        words = arg.split()
        if not words:
            if not a.turn_starts:
                self.ui.info("nothing to rewind")
                return
            for n in range(len(a.turn_starts)):
                files = a.checkpoints.files_since(n) if a.checkpoints else []
                extra = f"  ({len(files)} file(s) changed since)" if files else ""
                self.ui.console.print(Text(f"  {n + 1:>3}  ", style=self.ui.accent),
                                      Text(_one_line(a.turn_text(n), 70) + extra, style="dim"))
            self.ui.info("/rewind N goes back to just before turn N (both|chat|files; default both)")
            return
        try:
            n = int(words[0]) - 1
        except ValueError:
            self.ui.warn("usage: /rewind N [both|chat|files]")
            return
        what = words[1] if len(words) > 1 else "both"
        if what not in ("both", "chat", "files") or not 0 <= n < len(a.turn_starts):
            self.ui.warn(f"usage: /rewind N [both|chat|files] with N from 1 to {len(a.turn_starts)}")
            return
        if what in ("both", "files") and a.checkpoints:
            for line in a.checkpoints.undo_from_turn(n):
                self.ui.info(line)
        if what in ("both", "chat"):
            text = a.rewind(n)
            self.app.next_default = text
            self.ui.info(f"conversation is back to before turn {n + 1}; your message is in the input box")
        elif what == "files":
            a.pending_notes.append(f"[note: the user reverted the files you changed since turn {n + 1}]")

    def undo(self, a: "Agent", arg: str) -> None:
        if not a.checkpoints:
            self.ui.warn("no checkpoints in this session")
            return
        done = a.checkpoints.undo_last()
        if not done:
            self.ui.info("nothing to undo (only write_file/edit_file changes are tracked, not bash)")
            return
        for line in done:
            self.ui.info(line)
        a.pending_notes.append("[note: the user undid your last file change: " + "; ".join(done) + "]")

    def resume(self, a: "Agent", arg: str) -> None:
        cands = [m for m in list_sessions(a.profile.name, 500) if m["path"].parent != a.session_dir
                 and m["id"].startswith(arg)]
        if not cands:
            self.ui.warn("no session found")
            return
        if not arg and self.ui.session is not None and len(cands) > 1:
            self.sessions(a, "")
            self.ui.info("pick one with /resume <id> (Tab completes ids)")
            return
        self.app.load_session(cands[0]["path"])

    def sessions(self, a: "Agent", arg: str) -> None:
        t = Table(show_header=False, box=None, pad_edge=False, padding=(0, 2, 0, 2))
        for m in list_sessions(a.profile.name, 15):
            here = " ●" if m["path"].parent == a.session_dir else ""
            t.add_row(Text(m["id"] + here, style=self.ui.accent), Text(_ago(m["mtime"]), style="dim"),
                      Text(f"{m['turns']} turns", style="dim"), Text(m["title"] or "(untitled)"))
        self.ui.console.print(t)

    def rename(self, a: "Agent", arg: str) -> None:
        if not arg:
            self.ui.info(f"title: {a.title or '(none)'}")
            return
        a.title = arg.strip()[:80]
        a.save()
        self.app.update_title()
        self.ui.info(f"title: {a.title}")

    def fork(self, a: "Agent", arg: str) -> None:
        a.save()
        new_id = a.session_id.rsplit("-", 1)[0] + "-" + uuid.uuid4().hex[:4]
        dest = a.session_dir.parent / new_id
        shutil.copytree(a.session_dir, dest, ignore=shutil.ignore_patterns("subagents", "job-*.log"))
        data = json.loads((dest / "session.json").read_text())
        data["title"] = (arg or a.title or "fork") + " (fork)"
        (dest / "session.json").write_text(json.dumps(data, ensure_ascii=False, default=str))
        self.ui.info(f"saved a copy as {new_id}; /resume {new_id} brings you back to this point")

    def export(self, a: "Agent", arg: str) -> None:
        words = arg.split(maxsplit=1)
        fmt = words[0] if words and words[0] in ("md", "html") else "md"
        rest = words[1] if len(words) > 1 else (words[0] if words and words[0] not in ("md", "html") else "")
        if rest.endswith(".html"):
            fmt = "html"
        dest = a.ctx().resolve(rest) if rest else a.cwd / f"{a.profile.name}-{a.session_id}.{fmt}"
        md = transcript_markdown(a)
        if fmt == "html":
            con = Console(record=True, width=100, file=io.StringIO())
            con.print(Markdown(md))
            dest.write_text(con.export_html(inline_styles=True))
        else:
            dest.write_text(md)
        self.ui.info(f"wrote {dest}")

    def exit(self, a: "Agent", arg: str) -> None:
        raise EOFError

    # ------------------------------------------------------------ model & permissions

    def effort(self, a: "Agent", arg: str) -> None:
        if arg in EFFORTS:
            a.effort = arg
        elif arg:
            self.ui.warn(f"effort is one of {', '.join(EFFORTS)}")
        self.ui.info(f"effort: {a.effort}")

    def mode(self, a: "Agent", arg: str) -> None:
        if arg in MODES:
            a.permission_mode = arg
        elif arg:
            self.ui.warn(f"mode is one of {', '.join(MODES)}")
        self.ui.info(f"permission mode: {a.permission_mode}")

    def sandbox(self, a: "Agent", arg: str) -> None:
        if arg in SANDBOXES:
            a.sandbox_mode = arg
        elif arg:
            self.ui.warn(f"sandbox is one of {', '.join(SANDBOXES)}")
        self.ui.info(f"sandbox: {a.sandbox_mode}")

    def approvals(self, a: "Agent", arg: str) -> None:
        words = arg.split()
        project = set(load_project_allow(a.cwd))
        if words[:1] == ["clear"]:
            a.always.clear()
            remove_project_allow(a.cwd)
            self.ui.info("all saved approvals forgotten")
            return
        if words[:1] == ["rm"] and len(words) == 2:
            a.always.discard(words[1])
            remove_project_allow(a.cwd, words[1])
            self.ui.info(f"forgot {words[1]}")
            return
        if not a.always:
            self.ui.info("no saved approvals; answer a/p/P/A at an approval prompt to add one")
            return
        for k in sorted(a.always):
            self.ui.console.print(Text(f"  {k}", style=self.ui.accent),
                                  Text("  project" if k in project else "  session", style="dim"))

    def think(self, a: "Agent", arg: str) -> None:
        self.ui.show_thinking = not self.ui.show_thinking
        self.ui.info(f"show reasoning: {self.ui.show_thinking}")

    # ------------------------------------------------------------ context

    def context(self, a: "Agent", arg: str) -> None:
        def est(obj: Any) -> int:
            s = obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False)
            return int(len(s) / 3.5)

        system = est(a.messages[0]["content"]) if a.messages else 0
        tools = est(a.tool_schemas())
        parts = {"system prompt": system, "tool definitions": tools, "your messages": 0, "answers": 0,
                 "tool results": 0}
        for msg in a.messages[1:]:
            key = {"user": "your messages", "assistant": "answers", "tool": "tool results"}.get(msg["role"], "answers")
            parts[key] += est(msg.get("content") or "") + est(msg.get("tool_calls") or "")
        total = sum(parts.values()) or 1
        win = a.cfg.context_window
        t = Table(show_header=False, box=None, pad_edge=False, padding=(0, 2, 0, 2))
        for name, n in parts.items():
            bar = "█" * max(0, round(n * 30 / max(win, total)))
            t.add_row(name, f"~{n / 1000:.1f}k", Text(bar, style=self.ui.accent))
        self.ui.console.print(t)
        real = f"{a.last_prompt_tokens / 1000:.1f}k" if a.last_prompt_tokens else "not measured yet"
        self.ui.info(f"estimate ~{total / 1000:.1f}k of {win // 1000}k · last real prompt {real} · "
                     f"compacts at {a.cfg.compact_threshold // 1000}k")

    def plan(self, a: "Agent", arg: str) -> None:
        if a.plan:
            self.ui.show_plan(a.plan)
        else:
            self.ui.info("no plan")

    def notes(self, a: "Agent", arg: str) -> None:
        p = a.session_dir / "notes.md"
        self.ui.markdown(p.read_text() if p.exists() else "_no notes_")

    # ------------------------------------------------------------ files & output

    def cd(self, a: "Agent", arg: str) -> None:
        p = (a.cwd / Path(arg or "~").expanduser()).resolve()
        if p.is_dir():
            a.cwd = p
            self.ui.info(f"cwd: {p}")
        else:
            self.ui.warn(f"not a directory: {p}")

    def allow(self, a: "Agent", arg: str) -> None:
        if arg:
            p = (a.cwd / Path(arg).expanduser()).resolve()
            a.extra_writable.append(p)
        self.ui.info("writable: " + ", ".join(str(p) for p in [a.cwd, a.session_dir, *a.extra_writable]))

    def expand(self, a: "Agent", arg: str) -> None:
        if not self.ui.outputs:
            self.ui.info("no tool output yet")
            return
        try:
            n = int(arg) if arg else len(self.ui.outputs)
        except ValueError:
            self.ui.warn("usage: /expand [N]")
            return
        self.ui.page_output(n)

    def copy(self, a: "Agent", arg: str) -> None:
        text = self.ui.last_answer
        if not text:
            self.ui.info("no answer to copy yet")
            return
        if arg:
            blocks = code_blocks(text)
            try:
                text = blocks[int(arg) - 1]
            except (ValueError, IndexError):
                self.ui.warn(f"the last answer has {len(blocks)} code block(s)")
                return
        how = copy_to_clipboard(text)
        self.ui.info(f"copied {len(text)} chars via {how}" if how else "no clipboard available")

    def jobs(self, a: "Agent", arg: str) -> None:
        words = arg.split()
        if len(words) == 2 and words[0] in ("tail", "kill") and words[1].isdigit():
            item = a.jobs.items.get(int(words[1]))
            if not item:
                self.ui.warn(f"no job {words[1]}")
                return
            if words[0] == "kill":
                _kill(item)
                self.ui.info(f"job {words[1]} stopped")
            else:
                lines = item["log"].read_text(errors="replace").splitlines()[-40:]
                self.ui.console.print(Text("\n".join(lines) or "(no output)", style="dim"))
            return
        if not a.jobs.items:
            self.ui.info("no background jobs")
            return
        for jid, item in a.jobs.items.items():
            rc = item["proc"].poll()
            state = "running" if rc is None else f"exited {rc}"
            self.ui.console.print(Text(f"  {jid:>3} ", style=self.ui.accent), Text(f"{state:<10} ", style="dim"),
                                  Text(item["command"][:90]))

    # ------------------------------------------------------------ info

    def tools(self, a: "Agent", arg: str) -> None:
        t = Table(show_header=False, box=None)
        for tool in a.tools.values():
            t.add_row(Text(tool.name, style=self.ui.accent), Text(tool.risk, style="dim"),
                      Text(tool.description.splitlines()[0][:90], style="dim"))
        self.ui.console.print(t)

    def cost(self, a: "Agent", arg: str) -> None:
        self.ui.info(f"session: {a.total_prompt} prompt + {a.total_completion} completion tokens over {a.steps_total} "
                     f"steps · context now {a.last_prompt_tokens}/{a.cfg.context_window} · compacts at "
                     f"{a.cfg.compact_threshold}")

    def stats(self, a: "Agent", arg: str) -> None:
        tools = a.stats.get("tools", {})
        if tools:
            t = Table(box=None, pad_edge=False, padding=(0, 2, 0, 2))
            for col in ("tool", "calls", "errors", "time"):
                t.add_column(col, style="dim" if col != "tool" else self.ui.accent,
                             justify="right" if col != "tool" else "left")
            for name, st in sorted(tools.items(), key=lambda kv: -kv[1]["calls"]):
                t.add_row(name, str(st["calls"]), str(st["errors"]), f"{st['seconds']:.1f}s")
            self.ui.console.print(t)
        self.time(a, arg)

    def time(self, a: "Agent", arg: str) -> None:
        turns = a.stats.get("turns", [])
        if not turns:
            self.ui.info("no turns yet")
            return
        total = sum(t["seconds"] for t in turns)
        last = turns[-1]
        self.ui.info(f"last turn {last['seconds']:.0f}s · {last['steps']} steps · {last['completion']} tokens out · "
                     f"{len(turns)} turns, {total / 60:.1f} min in total")

    def trace(self, a: "Agent", arg: str) -> None:
        n = int(arg) if arg.isdigit() else 10
        log = a.session_dir / "actions.jsonl"
        if not log.exists():
            self.ui.info("no actions logged yet")
            return
        rows = [json.loads(x) for x in log.read_text().splitlines()[-n:] if x.strip()]
        for r in rows:
            mark = Text(" ✗ " if r.get("error") else " ✓ ", style="red" if r.get("error") else "green")
            args = json.dumps(r.get("args", {}), ensure_ascii=False)[:100]
            self.ui.console.print(Text(r.get("ts", "")[11:], style="dim"), mark,
                                  Text(str(r.get("name", r.get("type", ""))), style=self.ui.accent), Text(" " + args, style="dim"))

    def theme(self, a: "Agent", arg: str) -> None:
        if arg not in THEMES:
            self.ui.info(f"theme: {self.ui.settings.theme} (choices: {', '.join(THEMES)}; set it for good in settings.toml)")
            return
        self.app.apply_theme(arg)
        self.ui.info(f"theme: {arg} for this session")

    def diff_style(self, a: "Agent", arg: str) -> None:
        if arg in DIFF_STYLES:
            self.ui.settings.diff_style = arg
        self.ui.info(f"diff style: {self.ui.settings.diff_style}")

    def keys(self, a: "Agent", arg: str) -> None:
        rows = [
            ("Enter", "send"), ("Alt-Enter / Ctrl-J", "new line"), ("Tab", "complete commands, arguments, @files"),
            ("→ / Ctrl-E", "accept the grey suggestion from history"), ("Shift-Tab", "cycle permission mode"),
            ("Ctrl-C", "clear the input; twice on an empty line quits"), ("Esc (while working)", "stop the model"),
            ("typing while working", "queued and sent when the turn ends"),
            ("Esc Esc (empty input)", "edit your last message and resend it"),
            ("Ctrl-O", "show the last tool output in full"), ("Ctrl-X Ctrl-E", "edit the input in $EDITOR"),
            ("Ctrl-R", "search history"), ("Ctrl-D", "quit"),
        ]
        t = Table(show_header=False, box=None, pad_edge=False, padding=(0, 2, 0, 2))
        for k, v in rows:
            t.add_row(Text(k, style=self.ui.accent), Text(v, style="dim"))
        self.ui.console.print(t)
        self.ui.info("rebind in ~/.config/biss-harness/settings.toml under [keys] (expand, cycle_mode, edit_last, newline)")

    def doctor(self, a: "Agent", arg: str) -> None:
        checks: list[tuple[bool | None, str, str]] = []
        try:
            models = a.llm.ping()
            served = a.cfg.model in models
            checks.append((True, "model server", a.cfg.base_url))
            checks.append((served, "model", a.cfg.model + ("" if served else " not served; have: " + ", ".join(models[:4]))))
        except Exception as exc:
            checks.append((False, "model server", f"{a.cfg.base_url}: {type(exc).__name__}"))
        for tool in ("rg", "git", "jq", "docker", "uv"):
            checks.append((bool(shutil.which(tool)) or None, tool, shutil.which(tool) or "not found"))
        if sys.platform == "darwin":
            ok = bool(shutil.which("sandbox-exec"))
            checks.append((ok, "sandbox-exec", "available" if ok else "missing: sandbox modes will not work"))
        for path in sorted(_config.CONFIG_DIR.glob("*.toml")) + sorted((a.cwd / ".biss").glob("*.toml")):
            try:
                tomllib.loads(path.read_text())
                checks.append((True, "config", str(path)))
            except (OSError, tomllib.TOMLDecodeError) as exc:
                checks.append((False, "config", f"{path}: {exc}"))
        try:
            probe = _config.DATA_DIR / ".doctor"
            probe.write_text("ok")
            probe.unlink()
            checks.append((True, "data dir", str(_config.DATA_DIR)))
        except OSError as exc:
            checks.append((False, "data dir", str(exc)))
        for venv in sorted((_config.DATA_DIR).glob("*venv*")):
            py = venv / "bin" / "python"
            checks.append((py.exists() or None, "venv", str(venv)))
        hook_errors = getattr(a.events, "errors", [])
        if hook_errors:
            checks.append((False, "event handlers", f"{len(hook_errors)} error(s), last: {hook_errors[-1]}"))
        for ok, name, detail in checks:
            mark, style = ("✓", "green") if ok else ("✗", "red") if ok is False else ("–", "yellow")
            self.ui.console.print(Text(f"  {mark} ", style=style), Text(f"{name:<14}", style="bold"),
                                  Text(detail, style="dim"))


def _kill(item: dict[str, Any]) -> None:
    if item["proc"].poll() is None:
        try:
            os.killpg(item["proc"].pid, signal.SIGTERM)
        except ProcessLookupError:
            pass


def _one_line(text: str, n: int) -> str:
    s = " ".join(str(text).split())
    return s if len(s) <= n else s[: n - 1] + "…"


def transcript_markdown(a: "Agent") -> str:
    out = [f"# {a.title or a.profile.title}", "", f"_session {a.session_id} · {a.cwd}_", ""]
    for msg in a.messages[1:]:
        role, content = msg["role"], msg.get("content")
        if isinstance(content, list):
            content = "\n".join(p.get("text", "[image]") for p in content if isinstance(p, dict))
        content = str(content or "").strip()
        if role == "user":
            out += ["## You", "", content, ""]
        elif role == "assistant":
            if content:
                out += ["## Assistant", "", content, ""]
            for tc in msg.get("tool_calls") or []:
                fn = tc.get("function", {})
                out += [f"**→ {fn.get('name')}** `{str(fn.get('arguments', ''))[:300]}`", ""]
        elif role == "tool":
            body = content if len(content) < 3000 else content[:3000] + "\n… (cut)"
            out += ["```", body, "```", ""]
    return "\n".join(out)

