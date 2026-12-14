"""The agent loop: plan -> act with tools -> observe -> repeat, tuned for a small local model.

Design notes
- The system prompt is fixed for the whole session and history is append-only, so the server's
  prefix cache can reuse the KV state; only compaction rewrites history.
- Tool output is sanitised (control tokens) and truncated; full output goes to a file the model
  can page through.
- Small-model guards: argument repair/validation with precise errors, identical-call detection,
  empty-reply and cut-off nudges, plan reminders, and a final check against the open plan.
"""

from __future__ import annotations

import datetime as dt
import difflib
import json
import platform
import re
import time
import uuid
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import safety
from .checkpoints import Checkpoints
from .config import DATA_DIR, Config
from .events import EventBus
from .llm import LLM, Completion, LLMError, StreamEvent, ToolCall
from .profile import Profile
from .sanitize import clean, truncate
from .tools.base import Tool, ToolContext, ToolResult
from .tools.common import READ_ONLY_TOOLS, Jobs, bash


@dataclass
class Decision:
    allowed: bool
    always: bool = False  # allow this kind of action for the rest of the session
    feedback: str = ""
    prefix: str = ""  # bash only: allow commands starting with this prefix
    project: bool = False  # also save the allowance for this project (user data dir, not the repo)
    args: dict | None = None  # the user edited the arguments before approving


# Commands that may be auto-approved by a saved prefix must be one plain command.
_SHELL_META = re.compile(r"[;&|`<>\n]|\$\(")


def prefix_allows(prefix: str, command: str) -> bool:
    command = command.strip()
    if not prefix or _SHELL_META.search(command):
        return False
    return command == prefix or command.startswith(prefix + " ")


def default_prefix(command: str) -> str:
    """The prefix offered for "always allow": the program and its sub-command (git status)."""
    words = command.strip().split()
    if not words:
        return ""
    keep = words[:2] if len(words) > 1 and re.fullmatch(r"[a-z][a-z0-9-]*", words[1]) else words[:1]
    return " ".join(keep)


def title_from(text: str) -> str:
    for line in text.splitlines():
        line = line.strip()
        if line:
            return line[:70] + ("…" if len(line) > 70 else "")
    return ""


class NullUI:
    """UI for headless runs (sub-agents, evals): no prompts, everything risky is refused."""

    def __init__(self):
        self.log: list[str] = []

    def on_event(self, ev: StreamEvent) -> None: ...
    def stream_start(self) -> None: ...
    def assistant_done(self, comp: Completion) -> None: ...
    def tool_start(self, call: ToolCall, desc: str) -> None:
        self.log.append(f"{call.name} {desc[:200]}")
    def tool_done(self, call: ToolCall, result: ToolResult) -> None: ...
    def confirm(self, action: str, detail: str = "", **kw: Any) -> Decision:
        return Decision(False, feedback="not allowed in a headless sub-agent")
    def info(self, text: str) -> None: ...
    def warn(self, text: str) -> None: ...
    def show_plan(self, items: list[dict]) -> None: ...
    def ask(self, question: str) -> str:
        return ""


SUMMARY_PROMPT = """You are compacting an agent's working context. Write a dense summary that lets the
agent continue without the transcript. Use exactly these headings:

## Goal
## Done so far
## Key facts (paths, commands that worked, values, credentials, offsets, errors)
## Dead ends (what was tried and failed, so it is not repeated)
## Current state
## Next steps

Be specific: keep exact file paths, identifiers, numbers, flags and command lines. No filler."""

CHILD_PROMPT = """You are a research sub-agent. Investigate the task with the read-only tools, then reply
with a concise report (max ~300 words): findings with exact paths/line numbers/values, and
what you could not determine. Do not modify anything. Stop as soon as you can answer."""


class Agent:
    def __init__(self, cfg: Config, profile: Profile, ui: Any, cwd: Path, *,
                 session_dir: Path | None = None, parent: "Agent | None" = None, readonly: bool = False):
        self.cfg = cfg
        self.profile = profile
        self.ui = ui
        self.cwd = cwd.resolve()
        self.parent = parent
        self.readonly = readonly
        self.llm = parent.llm if parent else LLM(cfg)
        self.session_id = session_dir.name if session_dir else dt.datetime.now().strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:4]
        self.session_dir = session_dir or (DATA_DIR / "sessions" / profile.name / self.session_id)
        self.session_dir.mkdir(parents=True, exist_ok=True)
        self.permission_mode = cfg.permission_mode
        self.sandbox_mode = cfg.sandbox if cfg.sandbox else profile.default_sandbox
        self.effort = cfg.effort
        self.extra_writable: list[Path] = []
        self.scope = parent.scope if parent else safety.Scope()
        self.always: set[str] = set()
        self.jobs = parent.jobs if parent else Jobs()
        self.plan: list[dict[str, str]] = []
        self.read_files: set[str] = set()
        self.state: dict[str, Any] = {}  # profile-specific (findings, flags...)
        self.recent: deque[tuple[str, str]] = deque(maxlen=8)
        self.last_prompt_tokens = 0
        self.last_error: str | None = None
        self.total_prompt = 0
        self.total_completion = 0
        self.steps_total = 0
        if readonly:
            self.tools: dict[str, Tool] = {t.name: t for t in [*READ_ONLY_TOOLS, bash]}
        else:
            self.tools = {t.name: t for t in profile.tools}
        self.messages: list[dict[str, Any]] = [{"role": "system", "content": self._system_prompt()}]
        self.first_user_sent = False
        self.commands: dict[str, Any] = {}
        # Terminal-app bookkeeping; none of this is sent to the model.
        self.events = EventBus()
        self.checkpoints = None if readonly else Checkpoints(self.session_dir)
        self.turn_starts: list[int] = []  # index in messages of each turn's user message
        self.title = ""
        self.stats: dict[str, Any] = {"tools": {}, "turns": []}
        self.pending_notes: list[str] = []  # facts the user's actions created (e.g. /undo)
        self.busy = False
        if profile.on_start and not parent:
            profile.on_start(self)

    # ------------------------------------------------------------ setup

    def _system_prompt(self) -> str:
        if self.readonly:
            return CHILD_PROMPT + f"\n\nWorking directory: {self.cwd}"
        parts = [self.profile.system_prompt.strip()]
        index = self.profile.skill_index()
        if index:
            parts.append("# Playbooks\nLoad one with load_skill(name) when the task matches; follow it.\n" + index)
        parts.append(
            "# Environment\n"
            f"- Date: {dt.date.today().isoformat()}\n"
            f"- OS: macOS {platform.mac_ver()[0] or platform.release()} ({platform.machine()})\n"
            f"- Start directory: {self.cwd}\n"
            f"- Session folder (scratch space, saved outputs, notes): {self.session_dir}"
        )
        return "\n\n".join(parts)

    def command_names(self) -> list[str]:
        return list(self.commands)

    def tool_schemas(self) -> list[dict[str, Any]]:
        return [t.schema() for t in self.tools.values()]

    def ctx(self) -> ToolContext:
        return ToolContext(agent=self, cwd=self.cwd, session_dir=self.session_dir)

    def spawn_child(self) -> "Agent":
        sub = self.session_dir / "subagents" / uuid.uuid4().hex[:6]
        sub.mkdir(parents=True, exist_ok=True)
        child = Agent(self.cfg, self.profile, NullUI(), self.cwd, session_dir=sub, parent=self, readonly=True)
        child.sandbox_mode = "no-network" if self.sandbox_mode != "off" else "off"
        return child

    # ------------------------------------------------------------ public API

    def turn(self, text: str) -> str:
        """Process one user message until the model gives a final answer. Returns the answer."""
        if not self.title and not self.readonly:
            self.title = title_from(text)
        if self.pending_notes:
            text = "\n".join(self.pending_notes) + "\n\n" + text
            self.pending_notes = []
        if not self.first_user_sent and self.profile.intro and not self.readonly:
            extra = self.profile.intro(self)
            if extra:
                text = f"{text}\n\n<environment>\n{extra}\n</environment>"
        self.first_user_sent = True
        self.turn_starts.append(len(self.messages))
        self.messages.append({"role": "user", "content": text})
        self.request = text
        t0 = time.monotonic()
        before = (self.total_prompt, self.total_completion, self.steps_total)
        answer, interrupted = "", False
        self.busy = True
        self.events.emit("turn_start", text=text)
        try:
            answer = self._loop()
            return answer
        except KeyboardInterrupt:
            interrupted = True
            if hasattr(self.ui, "_stop_live"):
                self.ui._stop_live()
            self._close_dangling("interrupted by the user")
            self.messages.append({"role": "user", "content": "[The user interrupted. Wait for new instructions.]"})
            self.ui.warn("interrupted")
            return ""
        finally:
            self.busy = False
            secs = time.monotonic() - t0
            self.stats["turns"].append({
                "seconds": round(secs, 1), "prompt": self.total_prompt - before[0],
                "completion": self.total_completion - before[1], "steps": self.steps_total - before[2],
                "interrupted": interrupted})
            self.save()
            self.events.emit("turn_end", answer=answer, seconds=secs, interrupted=interrupted)

    def run_headless(self, task: str, max_steps: int = 25) -> str:
        self.max_steps_override = max_steps
        return self.turn(task)

    # ------------------------------------------------------------ loop

    def _loop(self) -> str:
        max_steps = getattr(self, "max_steps_override", None) or self.cfg.max_steps
        nudges = 0
        plan_checked = False
        wrapping = False
        for step in range(1, max_steps + 3):
            self.steps_total += 1
            if step == max_steps + 1 and not wrapping:
                wrapping = True
                self._close_dangling("step budget exhausted")
                self.messages.append({"role": "user", "content": (
                    "<reminder>Step budget exhausted. Run no more commands. Record anything not yet saved "
                    "(notes / findings), then reply with: what is done, what is not, and the exact next step.</reminder>")})
            if self.last_prompt_tokens > self.cfg.compact_threshold:
                self.compact()
            self.ui.stream_start()
            try:
                comp = self.llm.stream(self.messages, self.tool_schemas(), effort=self.effort,
                                       on_event=self.ui.on_event)
            except LLMError as exc:
                self.ui.warn(str(exc))
                self.last_error = str(exc)
                return ""
            self._account(comp)
            self.ui.assistant_done(comp)

            msg: dict[str, Any] = {"role": "assistant", "content": comp.content or ""}
            if comp.tool_calls:
                msg["tool_calls"] = [
                    {"id": c.id, "type": "function",
                     "function": {"name": c.name, "arguments": json.dumps(c.arguments, ensure_ascii=False)}}
                    for c in comp.tool_calls
                ]
            if not comp.tool_calls and not comp.content.strip():
                if nudges < 2:
                    nudges += 1
                    if comp.reasoning:
                        # The model thought but produced nothing: keep the thought as context.
                        msg["content"] = ""
                    self.messages.append(msg) if msg["content"] else None
                    self.messages.append({"role": "user", "content": "(Your reply was empty. Either call a tool or give your final answer now.)"})
                    continue
                return ""
            self.messages.append(msg)

            if not comp.tool_calls:
                if comp.finish_reason == "length" and nudges < 3:
                    nudges += 1
                    self.messages.append({"role": "user", "content": "(Your reply hit the length limit. Continue exactly where it stopped; be more concise.)"})
                    continue
                open_items = [i for i in self.plan if i.get("status") != "done"]
                if open_items and not plan_checked and not self.readonly and not wrapping:
                    plan_checked = True
                    listing = "\n".join(f"- [{i['status']}] {i['text']}" for i in open_items)
                    self.messages.append({"role": "user", "content": (
                        "<reminder>Your plan still has open items:\n" + listing +
                        "\nIf the task is finished, mark them done with todo and give the final answer. "
                        "If not, continue working. If you are blocked, say exactly why.</reminder>")})
                    continue
                return comp.content

            images: list[str] = []
            for call in comp.tool_calls:
                if wrapping and self.tools.get(call.name) and self.tools[call.name].risk != "read" and call.name not in ("notes", "record"):
                    result = ToolResult("error: budget exhausted, no more actions. Summarise now.", is_error=True)
                    self.messages.append({"role": "tool", "tool_call_id": call.id, "content": result.text})
                    continue
                result = self._run_call(call)
                images += result.images
                self.messages.append({"role": "tool", "tool_call_id": call.id, "content": self._format_result(call, result)})
            if images:
                content: list[dict[str, Any]] = [{"type": "text", "text": "Image(s) requested with view_image:"}]
                content += [{"type": "image_url", "image_url": {"url": u}} for u in images]
                self.messages.append({"role": "user", "content": content})
            if step % 8 == 0 and self.plan and not self.readonly:
                self._append_reminder()
            self.save()  # crash-safe: the session file is current after every tool round
        self.ui.warn(f"stopped after {max_steps} steps; say 'continue' to keep going")
        return self.messages[-1].get("content", "") if self.messages[-1]["role"] == "assistant" else ""

    def _account(self, comp: Completion) -> None:
        self.last_prompt_tokens = comp.prompt_tokens + comp.completion_tokens
        self.total_prompt += comp.prompt_tokens
        self.total_completion += comp.completion_tokens

    def _append_reminder(self) -> None:
        open_items = [i for i in self.plan if i.get("status") != "done"]
        if not open_items:
            return
        listing = "\n".join(f"- [{i['status']}] {i['text']}" for i in self.plan)
        last = self.messages[-1]
        if last["role"] == "tool":
            last["content"] += f"\n\n<reminder>Plan status:\n{listing}\nStay on the in_progress item; update todo when it changes.</reminder>"

    def _close_dangling(self, reason: str) -> None:
        """Ensure every tool_call in the last assistant message has a tool reply."""
        answered = {m.get("tool_call_id") for m in self.messages if m["role"] == "tool"}
        for m in reversed(self.messages):
            if m["role"] == "assistant":
                for tc in m.get("tool_calls") or []:
                    if tc["id"] not in answered:
                        self.messages.append({"role": "tool", "tool_call_id": tc["id"], "content": f"error: {reason}"})
                break

    # ------------------------------------------------------------ tools

    def _run_call(self, call: ToolCall) -> ToolResult:
        tool = self.tools.get(call.name)
        desc = ""
        if tool and tool.describe:
            try:
                desc = tool.describe(call.arguments)
            except Exception:
                desc = ""
        self.ui.tool_start(call, desc or json.dumps(call.arguments, ensure_ascii=False)[:300])
        self.events.emit("tool_start", call=call, tool=tool)
        t0 = time.monotonic()
        result = self._execute(call, tool)
        secs = time.monotonic() - t0
        st = self.stats["tools"].setdefault(call.name, {"calls": 0, "errors": 0, "seconds": 0.0})
        st["calls"] += 1
        st["errors"] += int(result.is_error)
        st["seconds"] += secs
        self.ui.tool_done(call, result)
        self.events.emit("tool_end", call=call, result=result, seconds=secs)
        self._log({"type": "tool", "name": call.name, "args": call.arguments,
                   "error": result.is_error, "result": result.text[:2000]})
        return result

    def _execute(self, call: ToolCall, tool: Tool | None) -> ToolResult:
        if tool is None:
            return ToolResult(f"error: unknown tool {call.name!r}. Available tools: {', '.join(self.tools)}", is_error=True)
        if call.parse_error:
            return ToolResult(f"error: {call.parse_error}. Raw arguments were: {call.raw_arguments[:300]!r}. "
                              "Send arguments as a JSON object matching the tool schema.", is_error=True)
        problem = tool.validate(call.arguments)
        if problem:
            return ToolResult(f"error: {problem}", is_error=True)

        key = call.name + json.dumps(call.arguments, sort_keys=True)
        repeats = [r for k, r in self.recent if k == key]
        if len(repeats) >= 2 and len(set(repeats)) == 1 and tool.risk in ("read", "exec"):
            return ToolResult("error: you already made this exact call twice with the same result. "
                              "Do not repeat it. Use what you learned, or try a different approach.", is_error=True)

        decision = self._permit(tool, call.arguments)
        if decision.allowed and decision.args:
            problem = self._apply_edited_args(call, tool, decision.args)
            if problem:
                return ToolResult(f"error: {problem}", is_error=True)
        if not decision.allowed:
            fb = f" User said: {decision.feedback}" if decision.feedback else ""
            return ToolResult(f"[harness policy, not a defence of the target] {call.name} was not run.{fb} "
                              "Do not retry it or look for a workaround; choose a different approach or ask the user.", is_error=True)

        wpath = self._write_target(tool, call.arguments)
        if wpath is not None:
            if self.checkpoints is not None:
                self.checkpoints.before_write(wpath, max(0, len(self.turn_starts) - 1), tool.name)
            self.events.emit("before_write", path=wpath, tool=tool.name)
        result = tool.run(self.ctx(), call.arguments)
        if wpath is not None and not result.is_error:
            self.events.emit("file_written", path=wpath, tool=tool.name)
        hook = getattr(self.profile, "on_tool_result", None)
        if hook:
            try:
                extra = hook(self, call.name, call.arguments, result)
            except Exception as exc:  # a profile hook must never break the loop
                extra = None
                self.ui.warn(f"on_tool_result hook failed: {exc}")
            if extra:  # first, so a small model reads it before long output
                result.text = f"{extra}\n\n{result.text}"
        self.recent.append((key, result.text[:500]))
        return result

    def _write_target(self, tool: Tool, args: dict[str, Any]) -> Path | None:
        if tool.risk != "write" or "path" not in tool.params or not args.get("path"):
            return None
        return self.ctx().resolve(str(args["path"]))

    def _apply_edited_args(self, call: ToolCall, tool: Tool, new: dict[str, Any]) -> str | None:
        """The user changed the arguments in the approval prompt: run those, and make the
        history say so, so the model sees what actually ran."""
        args = {**call.arguments, **new}
        problem = tool.validate(args)
        if problem:
            return problem
        if tool.name == "bash" and safety.classify(args.get("command", "")).level == "block":
            return "the edited command is blocked by policy"
        call.arguments.clear()
        call.arguments.update(args)
        for m in reversed(self.messages):
            if m["role"] == "assistant":
                for tc in m.get("tool_calls") or []:
                    if tc["id"] == call.id:
                        tc["function"]["arguments"] = json.dumps(args, ensure_ascii=False)
                break
        return None

    def write_preview(self, tool: Tool, args: dict[str, Any]) -> str:
        """Unified diff of what a write tool is about to do (for the approval prompt)."""
        try:
            path = self.ctx().resolve(str(args.get("path", "")))
            old = path.read_text(errors="replace") if path.is_file() else ""
            if tool.name == "edit_file":
                a, b = str(args.get("old_text", "")), str(args.get("new_text", ""))
                new = old.replace(a, b) if args.get("replace_all") else old.replace(a, b, 1)
            elif "content" in args:
                new = str(args["content"])
            else:
                return ""
            diff = difflib.unified_diff(old.splitlines(), new.splitlines(), f"a/{path.name}", f"b/{path.name}", lineterm="", n=2)
            return "\n".join(list(diff)[:400])
        except Exception:
            return ""

    def _permit(self, tool: Tool, args: dict[str, Any]) -> Decision:
        mode = self.permission_mode
        if tool.name == "bash":
            verdict = safety.classify(args.get("command", ""))
            if verdict.level == "block":
                return Decision(False, feedback=f"blocked by policy ({verdict.reason})")
            if self.readonly:
                ok = verdict.level == "safe"
                return Decision(ok, feedback="" if ok else "sub-agents may only run read-only commands")
            if mode == "yolo" or verdict.level == "safe":
                return Decision(True)
            if verdict.level == "network":
                if self.scope.all_in_scope(verdict.hosts) or "bash:network" in self.always:
                    return Decision(True)
                hosts = ", ".join(verdict.hosts) or "unknown host"
                return self._ask("bash:network", f"network command ({hosts})", args["command"])
            if verdict.level == "danger":
                return self._ask(None, f"bash ({verdict.reason})", args["command"])
            if "bash" in self.always or (mode == "auto" and self.sandbox_mode != "off"):
                return Decision(True)
            cmd = args["command"]
            if any(prefix_allows(k.split(":", 1)[1], cmd) for k in self.always if k.startswith("bash-prefix:")):
                return Decision(True)
            return self._ask("bash", "run command", cmd, prefix=default_prefix(cmd) if not _SHELL_META.search(cmd) else "")

        if self.readonly:
            return Decision(tool.risk == "read")
        if tool.risk == "read" or mode == "yolo":
            return Decision(True)
        desc = tool.describe(args) if tool.describe else json.dumps(args)[:300]
        if tool.risk == "write":
            path = str(args.get("path", ""))
            # tools without a path argument write only where their own code decides (inside the repo/cwd)
            inside = self._inside_workspace(path) if path else "path" not in tool.params
            if (mode in ("auto-edit", "auto") and inside) or ("write" in self.always and inside):
                return Decision(True)
            return self._ask("write" if inside else None, f"{tool.name}" + ("" if inside else " (outside working dir)"), desc,
                             preview=self.write_preview(tool, args))
        if tool.risk == "network":
            host = safety._HOSTISH.search(desc)
            if (host and self.scope.allows(host.group(1))) or f"net:{tool.name}" in self.always:
                return Decision(True)
            return self._ask(f"net:{tool.name}", tool.name, desc)
        # exec
        if tool.name in self.always or (mode == "auto" and self.sandbox_mode != "off"):
            return Decision(True)
        return self._ask(tool.name, tool.name, desc)

    def _inside_workspace(self, path: str) -> bool:
        p = self.ctx().resolve(path)
        roots = [self.cwd, self.session_dir, *self.extra_writable]
        if self.parent:
            roots.append(self.parent.cwd)
        return any(p == r or r in p.parents for r in roots)

    def _ask(self, always_key: str | None, action: str, detail: str, *, prefix: str = "", preview: str = "") -> Decision:
        self.events.emit("confirm", action=action)
        decision = self.ui.confirm(action, detail, always_key=always_key, prefix=prefix, preview=preview)
        self.events.emit("confirm_done", action=action, allowed=decision.allowed)
        if decision.allowed and always_key:
            keys = []
            if decision.always:
                keys.append(always_key)
            if decision.prefix and always_key == "bash":
                keys.append("bash-prefix:" + decision.prefix)
            for k in keys:
                self.always.add(k)
                if decision.project:
                    self.events.emit("allow_saved", key=k)
        return decision

    def _format_result(self, call: ToolCall, result: ToolResult) -> str:
        text = clean(result.text)
        text, cut = truncate(text, self.cfg.tool_output_chars)
        if cut:
            full = self.ctx().artifact_path(call.name)
            full.write_text(clean(result.text))
            text += f"\n[full output ({len(result.text)} chars) saved to {full}; page it with read_file offset/limit or grep]"
        return text

    # ------------------------------------------------------------ context

    def compact(self, focus: str = "") -> None:
        self.ui.info("compacting context…")
        transcript = []
        for m in self.messages[1:]:
            content = m.get("content")
            if isinstance(content, list):
                content = " ".join(p.get("text", "[image]") for p in content if isinstance(p, dict))
            content = content or ""
            if m["role"] == "tool":
                content = truncate(content, 900)[0]
            elif len(content) > 3000:
                content = truncate(content, 3000)[0]
            calls = ""
            for tc in m.get("tool_calls") or []:
                calls += f"\n-> {tc['function']['name']}({tc['function']['arguments'][:400]})"
            transcript.append(f"[{m['role']}] {content}{calls}")
        text = "\n\n".join(transcript)
        text = truncate(text, int(self.cfg.context_window * 2.2))[0]  # ~chars budget
        ask = SUMMARY_PROMPT + (f"\n\nPay special attention to: {focus}" if focus else "")
        comp = self.llm.stream(
            [{"role": "system", "content": ask}, {"role": "user", "content": text}],
            effort="off", max_tokens=2500, temperature=0.3,
        )
        notes_path = self.session_dir / "notes.md"
        notes = notes_path.read_text() if notes_path.exists() else ""
        plan = "\n".join(f"- [{i['status']}] {i['text']}" for i in self.plan)
        body = [f"[Earlier conversation was compacted.]\n\n{comp.content.strip()}"]
        if getattr(self, "request", ""):
            body.append(f"## Most recent user request (verbatim)\n{self.request[:4000]}")
        if notes:
            body.append(f"## Notes file\n{notes[-4000:]}")
        if plan:
            body.append(f"## Plan\n{plan}")
        body.append("Continue the task from the current state.")
        self.messages = [self.messages[0], {"role": "user", "content": "\n\n".join(body)}]
        self.turn_starts = []  # cannot rewind past a compaction
        self.last_prompt_tokens = 0
        self.recent.clear()
        (self.session_dir / f"compaction-{dt.datetime.now():%H%M%S}.md").write_text(comp.content)
        self.ui.info(f"context compacted ({comp.completion_tokens} token summary)")

    def clear(self) -> None:
        self.messages = [self.messages[0]]
        self.turn_starts = []
        self.plan = []
        self.recent.clear()
        self.last_prompt_tokens = 0
        self.first_user_sent = False

    # ------------------------------------------------------------ persistence

    def save(self) -> None:
        if self.readonly:
            return
        state = {
            "profile": self.profile.name, "cwd": str(self.cwd), "messages": self.messages,
            "plan": self.plan, "state": self.state, "scope": self.scope.entries,
            "saved": dt.datetime.now().isoformat(timespec="seconds"),
            "title": self.title, "turn_starts": self.turn_starts, "stats": self.stats,
        }
        path = self.session_dir / "session.json"
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, ensure_ascii=False, default=str))
        tmp.replace(path)

    def load(self, path: Path) -> None:
        data = json.loads(path.read_text())
        self.messages = data["messages"]
        self.messages[0] = {"role": "system", "content": self._system_prompt()}
        self.plan = data.get("plan", [])
        self.state = data.get("state", {})
        for e in data.get("scope", []):
            self.scope.add(e)
        self.first_user_sent = True
        self.title = data.get("title", "")
        self.stats = data.get("stats") or {"tools": {}, "turns": []}
        starts = data.get("turn_starts")
        if starts is None:  # older sessions: real prompts are user strings not written by the harness
            starts = [i for i, m in enumerate(self.messages) if m["role"] == "user" and isinstance(m.get("content"), str)
                      and not m["content"].startswith(("(", "<reminder", "[", "Image(s)"))]
        self.turn_starts = [i for i in starts if i < len(self.messages)]

    def rewind(self, turn: int) -> str:
        """Drop turn `turn` (0-based) and everything after it. Returns that turn's user text."""
        if not 0 <= turn < len(self.turn_starts):
            raise IndexError(turn)
        text = self.turn_text(turn)
        idx = self.turn_starts[turn]
        self.messages = self.messages[:idx]
        self.turn_starts = self.turn_starts[:turn]
        self.recent.clear()
        self.last_prompt_tokens = 0
        if turn == 0:
            self.first_user_sent = False  # the environment intro goes out again
        self.save()
        return text

    def turn_text(self, turn: int) -> str:
        """What the user typed for turn `turn` (0-based), without attachments and notes."""
        text = self.messages[self.turn_starts[turn]].get("content", "")
        if not isinstance(text, str):
            return ""
        while text.startswith("[note: "):  # notes queued by /undo and friends
            text = text.partition("\n")[2].lstrip("\n")
        return re.split(r"\n\n<(?:file|directory) path=|\n\n<environment>", text, maxsplit=1)[0]

    def _log(self, event: dict[str, Any]) -> None:
        event["ts"] = dt.datetime.now().isoformat(timespec="seconds")
        with (self.session_dir / "actions.jsonl").open("a") as fh:
            fh.write(json.dumps(event, ensure_ascii=False, default=str) + "\n")
