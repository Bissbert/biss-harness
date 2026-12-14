"""Coding-specific tools: repo map, project checks, git."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

from .base import ToolContext, ToolError, ToolResult, tool
from .common import bash

_SYMBOL = {
    ".py": re.compile(r"^\s*(?:async\s+)?(?:def|class)\s+(\w+)"),
    ".js": re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:function\*?\s+(\w+)|class\s+(\w+)|const\s+(\w+)\s*=\s*(?:async\s*)?\()"),
    ".ts": re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?(?:async\s+)?(?:function\*?\s+(\w+)|class\s+(\w+)|interface\s+(\w+)|type\s+(\w+)\s*=|const\s+(\w+)\s*=\s*(?:async\s*)?\()"),
    ".go": re.compile(r"^func\s+(?:\([^)]*\)\s*)?(\w+)|^type\s+(\w+)"),
    ".rs": re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:fn|struct|enum|trait|impl)\s+(\w+)"),
    ".java": re.compile(r"^\s*(?:public|private|protected)?\s*(?:static\s+)?(?:class|interface|enum|record)\s+(\w+)|^\s*(?:public|private|protected)\s+[\w<>\[\], ]+\s+(\w+)\s*\("),
    ".swift": re.compile(r"^\s*(?:public\s+|private\s+|internal\s+)?(?:func|class|struct|enum|protocol|extension)\s+(\w+)"),
    ".c": re.compile(r"^[A-Za-z_][\w \*]*\s\**(\w+)\s*\([^;]*$"),
    ".rb": re.compile(r"^\s*(?:def|class|module)\s+([\w.]+)"),
}
for ext, alias in ((".jsx", ".js"), (".tsx", ".ts"), (".mjs", ".js"), (".h", ".c"), (".cpp", ".c"), (".cc", ".c"),
                   (".kt", ".java"), (".cs", ".java")):
    _SYMBOL[ext] = _SYMBOL[alias]


def _files(root: Path) -> list[str]:
    if shutil.which("rg"):
        out = subprocess.run(["rg", "--files", "-g", "!.git"], cwd=root, capture_output=True, text=True, timeout=60)
        return sorted(out.stdout.splitlines())
    return sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.is_file() and ".git" not in p.parts)


@tool(
    "repo_map",
    """Overview of a codebase: files grouped by folder with their top-level classes/functions.
Use first in an unfamiliar repo, or with path= to map one sub-folder.""",
    params={
        "path": {"type": "string", "description": "Folder to map (default: working directory)"},
        "symbols": {"type": "boolean", "description": "Include symbols (default true)"},
    },
)
def repo_map(ctx: ToolContext, path: str = ".", symbols: bool = True) -> ToolResult:
    root = ctx.resolve(path)
    if not root.is_dir():
        raise ToolError(f"{root} is not a directory")
    files = _files(root)
    out: list[str] = []
    budget = 9000
    for rel in files:
        line = rel
        ext = Path(rel).suffix
        if symbols and ext in _SYMBOL:
            p = root / rel
            try:
                if p.stat().st_size < 400_000:
                    names = []
                    for src in p.read_text(errors="replace").splitlines():
                        m = _SYMBOL[ext].match(src)
                        if m:
                            name = next((g for g in m.groups() if g), None)
                            if name and name not in names:
                                names.append(name)
                    if names:
                        shown = names[:25]
                        line += ": " + ", ".join(shown) + (f" (+{len(names) - 25})" if len(names) > 25 else "")
            except OSError:
                pass
        out.append(line)
        budget -= len(line)
        if budget < 0:
            out.append(f"[... {len(files) - len(out)} more files; map a sub-folder with path=]")
            break
    return ToolResult("\n".join(out) or "(empty)", summary=f"{len(files)} files")


def _detect_checks(root: Path) -> dict[str, str]:
    checks: dict[str, str] = {}
    if (root / "pyproject.toml").exists() or (root / "setup.py").exists():
        runner = "uv run " if (root / "uv.lock").exists() and shutil.which("uv") else ""
        text = (root / "pyproject.toml").read_text() if (root / "pyproject.toml").exists() else ""
        if (root / "tests").exists() or "pytest" in text:
            checks["test"] = f"{runner}pytest -q -x"
        if "ruff" in text or shutil.which("ruff"):
            checks["lint"] = f"{runner}ruff check ."
        if "mypy" in text:
            checks["types"] = f"{runner}mypy ."
        elif "pyright" in text or "basedpyright" in text:
            checks["types"] = f"{runner}pyright"
    if (root / "package.json").exists():
        pm = "pnpm" if (root / "pnpm-lock.yaml").exists() else "yarn" if (root / "yarn.lock").exists() else \
             "bun" if (root / "bun.lockb").exists() else "npm"
        try:
            scripts = json.loads((root / "package.json").read_text()).get("scripts", {})
        except ValueError:
            scripts = {}
        for key, name in (("test", "test"), ("lint", "lint"), ("types", "typecheck"), ("types", "check"), ("build", "build")):
            if name in scripts and key not in checks:
                checks[key] = f"{pm} run {name}" + (" -- --run" if name == "test" and "vitest" in scripts.get(name, "") else "")
        if "types" not in checks and (root / "tsconfig.json").exists():
            checks["types"] = "npx tsc --noEmit"
    if (root / "Cargo.toml").exists():
        checks.update({"build": "cargo check", "test": "cargo test", "lint": "cargo clippy -q"})
    if (root / "go.mod").exists():
        checks.update({"build": "go build ./...", "test": "go test ./...", "lint": "go vet ./..."})
    if (root / "Package.swift").exists():
        checks.update({"build": "swift build", "test": "swift test"})
    for f in ("justfile", "Justfile"):
        if (root / f).exists():
            text = (root / f).read_text()
            for key in ("test", "lint", "check"):
                if re.search(rf"(?m)^{key}\b.*:", text):
                    checks[key if key != "check" else "types"] = f"just {key}"
    if (root / "Makefile").exists() and "test" not in checks:
        if re.search(r"(?m)^test:", (root / "Makefile").read_text()):
            checks["test"] = "make test"
    return checks


@tool(
    "run_checks",
    """Run the project's verification commands (auto-detected test/lint/types/build), or one of them.
Call with which="list" to see the detected commands. Use after every meaningful change.""",
    params={
        "which": {"type": "string", "enum": ["all", "test", "lint", "types", "build", "list"]},
        "args": {"type": "string", "description": "Extra arguments, e.g. a test file or -k filter (single check only)"},
    },
    risk="exec",
    describe=lambda a: f"run {a.get('which', 'all')} checks {a.get('args', '')}".strip(),
)
def run_checks(ctx: ToolContext, which: str = "all", args: str = "") -> ToolResult:
    root = ctx.cwd
    checks = _detect_checks(root)
    if which == "list":
        return ToolResult(json.dumps(checks, indent=1) if checks else "no checks detected; use bash")
    if not checks:
        raise ToolError("no test/lint commands detected for this project; run them with bash")
    selected = checks if which == "all" else {which: checks.get(which, "")}
    if not all(selected.values()):
        raise ToolError(f"no {which} command detected; detected: {json.dumps(checks)}")
    reports, failed = [], []
    for name, cmd in selected.items():
        full = f"{cmd} {args}".strip() if which != "all" else cmd
        res = bash.handler(ctx, command=full, timeout=600)
        ok = not res.is_error
        if not ok:
            failed.append(name)
        reports.append(f"## {name}: {'PASS' if ok else 'FAIL'}  ({full})\n{res.text[-3500:] if not ok else res.text[-600:]}")
    head = "ALL PASSED" if not failed else f"FAILED: {', '.join(failed)}"
    return ToolResult(head + "\n\n" + "\n\n".join(reports), is_error=bool(failed), summary=head)


@tool(
    "git",
    """Read-only git helpers: status, diff (working tree or staged), log, show <rev>, blame <file>.""",
    params={
        "action": {"type": "string", "enum": ["status", "diff", "diff_staged", "log", "show", "blame"]},
        "target": {"type": "string", "description": "File path or revision, depending on action"},
    },
    required=["action"],
)
def git(ctx: ToolContext, action: str, target: str = "") -> ToolResult:
    base = ["git", "--no-pager", "-c", "color.ui=never"]
    argv = {
        "status": ["status", "--short", "--branch"],
        "diff": ["diff", "--stat", "-p"] + ([target] if target else []),
        "diff_staged": ["diff", "--cached", "-p"] + ([target] if target else []),
        "log": ["log", "--oneline", "-20"] + ([target] if target else []),
        "show": ["show", "--stat", "-p", target or "HEAD"],
        "blame": ["blame", "-w", "--date=short", target],
    }[action]
    if action == "blame" and not target:
        raise ToolError("blame needs target=<file>")
    proc = subprocess.run(base + argv, cwd=ctx.cwd, capture_output=True, text=True, errors="replace")
    if proc.returncode != 0:
        raise ToolError(proc.stderr.strip()[:500] or "git failed")
    return ToolResult(proc.stdout or "(no output)", summary=f"git {action}: {len(proc.stdout.splitlines())} lines")


CODE_TOOLS = [repo_map, run_checks, git]
