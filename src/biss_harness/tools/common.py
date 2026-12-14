"""Tools shared by every profile: shell, files, search, notes, plan, vision, skills, sub-agents."""

from __future__ import annotations

import base64
import difflib
import json
import mimetypes
import os
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from .. import safety
from ..config import child_env
from .base import Tool, ToolContext, ToolError, ToolResult, tool

# ---------------------------------------------------------------- shell


def _sandbox_argv(ctx: ToolContext, argv: list[str]) -> list[str]:
    mode = ctx.agent.sandbox_mode
    profile = safety.sandbox_profile(mode, [ctx.cwd, ctx.session_dir, *ctx.agent.extra_writable])
    if not profile or not shutil.which("sandbox-exec"):
        return argv
    path = ctx.session_dir / f"sandbox-{mode}.sb"
    if not path.exists() or path.read_text() != profile:
        path.write_text(profile)
    return ["sandbox-exec", "-f", str(path), *argv]


_CWD_MARK = "__BISS_CWD__"


def _describe_bash(args: dict[str, Any]) -> str:
    return args.get("command", "")


@tool(
    "bash",
    """Run a bash command in the working directory and return stdout+stderr and exit code.
The working directory persists between calls (cd works). Use for builds, tests, CLI tools,
scripts. Prefer read_file/grep/edit_file for reading and editing files.
Set background=true for servers/listeners/long jobs, then use the job tool to read output.""",
    params={
        "command": {"type": "string", "description": "The bash command to run"},
        "timeout": {"type": "integer", "description": "Seconds before the command is killed (default 120, max 1800)"},
        "background": {"type": "boolean", "description": "Start detached and return a job id immediately"},
    },
    required=["command"],
    risk="exec",
    describe=_describe_bash,
)
def bash(ctx: ToolContext, command: str, timeout: int = 120, background: bool = False) -> ToolResult:
    timeout = max(1, min(int(timeout or 120), 1800))
    if background:
        return ctx.agent.jobs.start(ctx, command)
    script = f"{command}\n__rc=$?\nprintf '\\n{_CWD_MARK}%s\\n' \"$PWD\"\nexit $__rc"
    argv = _sandbox_argv(ctx, ["/bin/bash", "-c", script])
    env = child_env({"PAGER": "cat", "GIT_PAGER": "cat", "TERM": "dumb", "NO_COLOR": "1",
                     "PYTHONUNBUFFERED": "1"})
    proc = subprocess.Popen(argv, cwd=ctx.cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            stdin=subprocess.DEVNULL, env=env, start_new_session=True)
    try:
        out, _ = proc.communicate(timeout=timeout)
        timed_out = False
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        out, _ = proc.communicate()
        timed_out = True
    except KeyboardInterrupt:
        os.killpg(proc.pid, signal.SIGKILL)
        proc.communicate()
        raise
    text = out.decode("utf-8", errors="replace")
    idx = text.rfind(_CWD_MARK)
    if idx != -1:
        new_cwd = text[idx + len(_CWD_MARK):].strip()
        text = text[:idx].rstrip("\n")
        if new_cwd and Path(new_cwd).is_dir():
            ctx.agent.cwd = Path(new_cwd)
    rc = proc.returncode
    status = f"[timed out after {timeout}s]" if timed_out else f"[exit {rc}]"
    if "Operation not permitted" in text and ctx.agent.sandbox_mode != "off":
        status += " (sandbox may have blocked a write or network access; ask the user to /sandbox off if needed)"
    body = text if text.strip() else "(no output)"
    return ToolResult(f"{body}\n{status}", is_error=timed_out or rc != 0,
                      summary=f"{status} {len(text.splitlines())} lines")


class Jobs:
    def __init__(self):
        self.items: dict[int, dict[str, Any]] = {}
        self._n = 0

    def start(self, ctx: ToolContext, command: str) -> ToolResult:
        self._n += 1
        log = ctx.session_dir / f"job-{self._n}.log"
        fh = log.open("wb")
        proc = subprocess.Popen(_sandbox_argv(ctx, ["/bin/bash", "-c", command]), cwd=ctx.cwd,
                                stdout=fh, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                env=child_env(), start_new_session=True)
        self.items[self._n] = {"proc": proc, "log": log, "command": command, "started": time.time()}
        time.sleep(0.5)
        return ToolResult(f"started job {self._n} (pid {proc.pid}); output -> job tool with id={self._n}")

    def kill_all(self) -> None:
        for item in self.items.values():
            if item["proc"].poll() is None:
                try:
                    os.killpg(item["proc"].pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass


@tool(
    "job",
    "Inspect background jobs started with bash(background=true): list, read output, or kill.",
    params={
        "action": {"type": "string", "enum": ["list", "output", "kill"]},
        "id": {"type": "integer", "description": "Job id (for output/kill)"},
        "tail": {"type": "integer", "description": "Only the last N lines of output (default 80)"},
    },
    required=["action"],
)
def job(ctx: ToolContext, action: str, id: int | None = None, tail: int = 80) -> str:
    jobs = ctx.agent.jobs
    if action == "list":
        if not jobs.items:
            return "no jobs"
        rows = []
        for jid, item in jobs.items.items():
            rc = item["proc"].poll()
            state = "running" if rc is None else f"exited {rc}"
            rows.append(f"{jid}: {state}  {item['command'][:100]}")
        return "\n".join(rows)
    if id not in jobs.items:
        raise ToolError(f"no job {id}; use action=list")
    item = jobs.items[id]
    if action == "kill":
        if item["proc"].poll() is None:
            os.killpg(item["proc"].pid, signal.SIGTERM)
        return f"job {id} terminated"
    lines = item["log"].read_text(errors="replace").splitlines()
    rc = item["proc"].poll()
    state = "running" if rc is None else f"exited {rc}"
    return f"[job {id} {state}, {len(lines)} lines]\n" + "\n".join(lines[-max(1, tail):])


# ---------------------------------------------------------------- files


def _is_binary(path: Path) -> bool:
    with path.open("rb") as fh:
        chunk = fh.read(4096)
    return b"\x00" in chunk


@tool(
    "read_file",
    """Read a text file with line numbers. For big files read a window with offset/limit.
Binary files are refused (use bash with xxd/strings/file). Images: use view_image.""",
    params={
        "path": {"type": "string"},
        "offset": {"type": "integer", "description": "First line to show, 1-based (default 1)"},
        "limit": {"type": "integer", "description": "Max lines (default 400)"},
    },
    required=["path"],
)
def read_file(ctx: ToolContext, path: str, offset: int = 1, limit: int = 400) -> ToolResult:
    p = ctx.resolve(path)
    if not p.exists():
        near = difflib.get_close_matches(p.name, [c.name for c in p.parent.glob("*")] if p.parent.exists() else [], n=3)
        hint = f" Similar: {', '.join(near)}" if near else ""
        raise ToolError(f"{p} does not exist.{hint}")
    if p.is_dir():
        raise ToolError(f"{p} is a directory; use list_files")
    if _is_binary(p):
        kind = mimetypes.guess_type(p.name)[0] or "binary"
        raise ToolError(f"{p} is {kind} ({p.stat().st_size} bytes); use bash (file/xxd/strings) or view_image")
    lines = p.read_text(errors="replace").splitlines()
    offset = max(1, int(offset or 1))
    limit = max(1, min(int(limit or 400), 2000))
    window = lines[offset - 1 : offset - 1 + limit]
    width = len(str(offset + len(window)))
    body = "\n".join(f"{i:>{width}}\t{line[:2000]}" for i, line in enumerate(window, start=offset))
    more = ""
    if offset - 1 + limit < len(lines):
        more = f"\n[showing lines {offset}-{offset + len(window) - 1} of {len(lines)}; use offset={offset + limit} to continue]"
    ctx.agent.read_files.add(str(p))
    return ToolResult(body + more, summary=f"{len(window)} lines of {len(lines)}")


@tool(
    "write_file",
    "Create or overwrite a file with the given full content. Parent folders are created.",
    params={"path": {"type": "string"}, "content": {"type": "string"}},
    required=["path", "content"],
    risk="write",
    describe=lambda a: f"write {a.get('path')} ({len(a.get('content', ''))} chars)",
)
def write_file(ctx: ToolContext, path: str, content: str) -> str:
    p = ctx.resolve(path)
    existed = p.exists()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content)
    ctx.agent.read_files.add(str(p))
    return f"{'overwrote' if existed else 'created'} {p} ({len(content.splitlines())} lines)"


def _flex_find(text: str, old: str) -> tuple[int, int] | None:
    """Find old in text ignoring differences in indentation/trailing whitespace per line."""
    old_lines = [l.strip() for l in old.strip("\n").splitlines()]
    if not old_lines:
        return None
    lines = text.splitlines(keepends=True)
    stripped = [l.strip() for l in lines]
    hits = []
    for i in range(len(lines) - len(old_lines) + 1):
        if stripped[i : i + len(old_lines)] == old_lines:
            hits.append(i)
    if len(hits) != 1:
        return None
    i = hits[0]
    start = sum(len(l) for l in lines[:i])
    end = start + sum(len(l) for l in lines[i : i + len(old_lines)])
    return start, end


def _reindent(new: str, original_block: str) -> str:
    """Shift new text so its first line matches the indentation of the replaced block."""
    first_orig = next((l for l in original_block.splitlines() if l.strip()), "")
    first_new = next((l for l in new.splitlines() if l.strip()), "")
    want = len(first_orig) - len(first_orig.lstrip())
    have = len(first_new) - len(first_new.lstrip())
    delta = want - have
    if delta == 0:
        return new
    out = []
    for line in new.splitlines():
        if delta > 0:
            out.append(" " * delta + line if line.strip() else line)
        else:
            cut = min(-delta, len(line) - len(line.lstrip()))
            out.append(line[cut:])
    return "\n".join(out) + ("\n" if original_block.endswith("\n") else "")


@tool(
    "edit_file",
    """Replace an exact snippet in a file. old_text must match exactly once (copy it from
read_file output WITHOUT the line-number prefix; include a few surrounding lines to make it
unique). Set replace_all=true to replace every occurrence. To create a file use write_file.""",
    params={
        "path": {"type": "string"},
        "old_text": {"type": "string", "description": "Existing text to replace"},
        "new_text": {"type": "string", "description": "Replacement text"},
        "replace_all": {"type": "boolean"},
    },
    required=["path", "old_text", "new_text"],
    risk="write",
    describe=lambda a: f"edit {a.get('path')}",
)
def edit_file(ctx: ToolContext, path: str, old_text: str, new_text: str, replace_all: bool = False) -> ToolResult:
    p = ctx.resolve(path)
    if not p.is_file():
        raise ToolError(f"{p} does not exist; use write_file to create it")
    text = p.read_text()
    # Models often paste read_file line numbers; strip "  12\t" prefixes if every line has one.
    if all(re.match(r"^\s*\d+\t", l) for l in old_text.splitlines() if l):
        old_text = re.sub(r"(?m)^\s*\d+\t", "", old_text)
    count = text.count(old_text)
    note = ""
    if count == 1 or (count > 1 and replace_all):
        updated = text.replace(old_text, new_text) if replace_all else text.replace(old_text, new_text, 1)
    elif count > 1:
        raise ToolError(f"old_text occurs {count} times; add more surrounding lines or set replace_all=true")
    else:
        span = _flex_find(text, old_text)
        if span is None:
            best = difflib.get_close_matches(old_text.strip().splitlines()[0].strip() if old_text.strip() else "",
                                             [l.strip() for l in text.splitlines()], n=1, cutoff=0.5)
            hint = ""
            if best:
                lineno = [l.strip() for l in text.splitlines()].index(best[0]) + 1
                hint = f" Closest line is {lineno}: {best[0]!r}. Re-read the file around it."
            raise ToolError(f"old_text not found in {p}.{hint}")
        start, end = span
        updated = text[:start] + _reindent(new_text, text[start:end]) + text[end:]
        note = " (matched ignoring whitespace)"
    p.write_text(updated)
    diff = "".join(difflib.unified_diff(text.splitlines(keepends=True), updated.splitlines(keepends=True),
                                         fromfile=str(p), tofile=str(p), n=1))
    return ToolResult(f"edited {p}{note}\n{diff[:3000]}", summary=f"edited {p.name}{note}")


@tool(
    "list_files",
    "List files (recursively, respecting .gitignore) matching an optional glob such as '*.py' or 'src/**/*.ts'.",
    params={
        "path": {"type": "string", "description": "Directory (default: working directory)"},
        "glob": {"type": "string"},
        "max": {"type": "integer", "description": "Max entries (default 300)"},
    },
)
def list_files(ctx: ToolContext, path: str = ".", glob: str | None = None, max: int = 300) -> ToolResult:
    root = ctx.resolve(path)
    if not root.is_dir():
        raise ToolError(f"{root} is not a directory")
    if shutil.which("rg"):
        cmd = ["rg", "--files", "--hidden", "-g", "!.git"]
        if glob:
            cmd += ["-g", glob]
        out = subprocess.run(cmd, cwd=root, capture_output=True, text=True, timeout=60).stdout.splitlines()
    else:
        out = [str(p.relative_to(root)) for p in root.rglob(glob or "*") if p.is_file()]
    out.sort()
    shown = out[: max]
    more = f"\n[{len(out) - len(shown)} more]" if len(out) > len(shown) else ""
    return ToolResult(("\n".join(shown) or "(no files)") + more, summary=f"{len(out)} files")


@tool(
    "grep",
    "Search file contents with ripgrep (regex). Returns file:line:match.",
    params={
        "pattern": {"type": "string", "description": "Regular expression"},
        "path": {"type": "string", "description": "File or directory (default: working directory)"},
        "glob": {"type": "string", "description": "Filter files, e.g. '*.py'"},
        "ignore_case": {"type": "boolean"},
        "context": {"type": "integer", "description": "Lines of context around matches"},
        "binary": {"type": "boolean", "description": "Also search binary files (-a)"},
    },
    required=["pattern"],
)
def grep(ctx: ToolContext, pattern: str, path: str = ".", glob: str | None = None,
         ignore_case: bool = False, context: int = 0, binary: bool = False) -> ToolResult:
    target = ctx.resolve(path)
    cmd = ["rg", "-n", "--no-heading", "--color=never", "-M", "400", "--max-count", "50"]
    if ignore_case:
        cmd.append("-i")
    if context:
        cmd += ["-C", str(min(int(context), 10))]
    if glob:
        cmd += ["-g", glob]
    if binary:
        cmd.append("-a")
    cmd += ["-e", pattern, str(target)]
    proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=120)
    if proc.returncode == 1:
        return ToolResult("no matches", summary="no matches")
    if proc.returncode > 1:
        raise ToolError(proc.stderr.strip()[:500])
    out = proc.stdout.replace(str(ctx.cwd) + "/", "")
    return ToolResult(out, summary=f"{len(out.splitlines())} matching lines")


# ---------------------------------------------------------------- memory & planning


@tool(
    "notes",
    """Persistent working notes for this session (they survive context compaction).
Record facts you will need later: credentials found, offsets, hypotheses ruled out,
decisions. Keep entries short.""",
    params={
        "action": {"type": "string", "enum": ["read", "append", "replace"]},
        "text": {"type": "string"},
    },
    required=["action"],
)
def notes(ctx: ToolContext, action: str, text: str = "") -> str:
    path = ctx.session_dir / "notes.md"
    if action == "read":
        return path.read_text() if path.exists() else "(no notes yet)"
    if not text:
        raise ToolError("text is required for append/replace")
    if action == "append":
        with path.open("a") as fh:
            fh.write(f"- {text.strip()}\n")
    else:
        path.write_text(text.strip() + "\n")
    return "notes saved"


@tool(
    "todo",
    """Set the task plan. Send the FULL list every time, each item with a status.
Exactly one item should be in_progress while working. Mark items done as soon as they are.""",
    params={
        "items": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "text": {"type": "string"},
                    "status": {"type": "string", "enum": ["pending", "in_progress", "done"]},
                },
                "required": ["text", "status"],
            },
        }
    },
    required=["items"],
)
def todo(ctx: ToolContext, items: list[dict[str, str]]) -> ToolResult:
    clean = []
    for item in items:
        if isinstance(item, str):
            item = {"text": item, "status": "pending"}
        clean.append({"text": str(item.get("text", "")), "status": item.get("status", "pending")})
    ctx.agent.plan = clean
    (ctx.session_dir / "plan.json").write_text(json.dumps(clean, indent=1))
    ctx.agent.ui.show_plan(clean)
    left = sum(1 for i in clean if i["status"] != "done")
    return ToolResult(f"plan updated: {left} of {len(clean)} open", summary=f"{left}/{len(clean)} open")


@tool(
    "ask_user",
    "Ask the user a short question when you are blocked on a decision only they can make.",
    params={"question": {"type": "string"}},
    required=["question"],
)
def ask_user(ctx: ToolContext, question: str) -> str:
    answer = ctx.agent.ui.ask(question)
    return f"user answered: {answer}" if answer else "user gave no answer; proceed with your best judgement"


# ---------------------------------------------------------------- vision


@tool(
    "view_image",
    "Look at an image file (png/jpg/gif/webp/bmp): screenshots, stego candidates, diagrams, QR codes.",
    params={"path": {"type": "string"}},
    required=["path"],
)
def view_image(ctx: ToolContext, path: str) -> ToolResult:
    p = ctx.resolve(path)
    if not p.is_file():
        raise ToolError(f"{p} does not exist")
    mime = mimetypes.guess_type(p.name)[0] or ""
    data = p.read_bytes()
    if mime not in ("image/png", "image/jpeg", "image/gif", "image/webp") or len(data) > 4_000_000:
        # Convert anything unusual (bmp, tiff, huge files) to a bounded PNG with sips (macOS).
        tmp = Path(tempfile.mkdtemp()) / "view.png"
        proc = subprocess.run(["sips", "-s", "format", "png", "-Z", "1600", str(p), "--out", str(tmp)],
                              capture_output=True, text=True)
        if proc.returncode != 0 or not tmp.exists():
            raise ToolError(f"cannot convert {p} to an image: {proc.stderr.strip()[:200]}")
        data, mime = tmp.read_bytes(), "image/png"
    url = f"data:{mime};base64,{base64.b64encode(data).decode()}"
    return ToolResult(f"image {p.name} attached below ({len(data)} bytes)", images=[url])


# ---------------------------------------------------------------- web


@tool(
    "web_fetch",
    "Fetch a URL over HTTP(S) and return the response text (HTML is reduced to text). For docs, writeups, APIs.",
    params={
        "url": {"type": "string"},
        "raw": {"type": "boolean", "description": "Return raw body without HTML stripping"},
    },
    required=["url"],
    risk="network",
    describe=lambda a: f"GET {a.get('url')}",
)
def web_fetch(ctx: ToolContext, url: str, raw: bool = False) -> ToolResult:
    import httpx

    if not re.match(r"^https?://", url):
        raise ToolError("url must start with http:// or https://")
    resp = httpx.get(url, follow_redirects=True, timeout=30, headers={"User-Agent": "Mozilla/5.0 (local agent)"})
    body = resp.text
    if not raw and "html" in resp.headers.get("content-type", ""):
        body = re.sub(r"(?is)<(script|style|noscript|svg)[^>]*>.*?</\1>", "", body)
        body = re.sub(r"(?i)<br\s*/?>|</(p|div|li|h\d|tr)>", "\n", body)
        body = re.sub(r"<[^>]+>", "", body)
        import html as _html

        body = _html.unescape(body)
        body = re.sub(r"\n\s*\n+", "\n\n", body)
    return ToolResult(f"HTTP {resp.status_code} {resp.url}\n\n{body.strip()}", summary=f"HTTP {resp.status_code}")


# ---------------------------------------------------------------- skills


@tool(
    "load_skill",
    "Load a playbook (step-by-step method + commands) by name. Names are listed in the system prompt.",
    params={"name": {"type": "string"}},
    required=["name"],
)
def load_skill(ctx: ToolContext, name: str) -> str:
    skills = ctx.agent.profile.skills()
    key = name.strip().lower().removesuffix(".md")
    if key not in skills:
        close = difflib.get_close_matches(key, list(skills), n=3, cutoff=0.3)
        raise ToolError(f"unknown skill {name!r}. Available: {', '.join(sorted(skills))}"
                        + (f". Did you mean {', '.join(close)}?" if close else ""))
    return skills[key].read_text()


# ---------------------------------------------------------------- sub-agents


@tool(
    "subagents",
    """Run up to 4 independent research sub-tasks in parallel, each in a fresh context with
read-only tools (read_file, grep, list_files, bash with read-only commands). Each returns a
short report. Use to explore several files/hypotheses at once without filling your context.
Give each task everything it needs: paths, the exact question, and what to report.""",
    params={
        "tasks": {"type": "array", "items": {"type": "string"}, "description": "One self-contained instruction per sub-agent"},
    },
    required=["tasks"],
)
def subagents(ctx: ToolContext, tasks: list[str]) -> ToolResult:
    tasks = [t for t in tasks if str(t).strip()][:4]
    if not tasks:
        raise ToolError("no tasks given")
    parent = ctx.agent
    lock = threading.Lock()

    def run_one(idx_task: tuple[int, str]) -> str:
        idx, task = idx_task
        child = parent.spawn_child()
        try:
            answer = child.run_headless(task)
        except Exception as exc:  # report, don't crash the parent
            answer = f"(sub-agent failed: {exc})"
        with lock:
            parent.ui.info(f"sub-agent {idx + 1}/{len(tasks)} finished")
        return f"## Sub-agent {idx + 1}: {task[:120]}\n{answer.strip()}"

    with ThreadPoolExecutor(max_workers=min(len(tasks), parent.cfg.subagent_concurrency)) as pool:
        reports = list(pool.map(run_one, enumerate(tasks)))
    return ToolResult("\n\n".join(reports), summary=f"{len(tasks)} sub-agent reports")


READ_ONLY_TOOLS: list[Tool] = [read_file, list_files, grep]
CORE_TOOLS: list[Tool] = [bash, job, read_file, write_file, edit_file, list_files, grep, notes, todo,
                          ask_user, view_image, web_fetch, load_skill, subagents]
