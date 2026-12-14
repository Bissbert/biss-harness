#!/usr/bin/env python3
"""Run eval tasks against a harness in non-interactive mode and grade them.

Standard library only. The runner itself runs on the host, but every harness run, setup
script, check and solution runs inside a docker container (image biss-harness-test by default).
Typical use, from the repository root:

    uv run python evals/run.py --harness bcode --parallel 2
    uv run python evals/run.py --self-test            # no model: check fails before, solution passes
    uv run python evals/run.py --validate path/to/task.toml

See evals/README.md for the task format.
"""

from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import tomllib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

EVALS = Path(__file__).resolve().parent
REPO = EVALS.parent
TASKS = EVALS / "tasks"
RUNS = EVALS / ".runs"
CHECK_KEYS = ("shell", "regex", "flag")
STATUSES = ("pass", "fail", "timeout", "error", "skip")
_print_lock = threading.Lock()


def log(msg: str) -> None:
    with _print_lock:
        print(msg, file=sys.stderr, flush=True)


# ---------------------------------------------------------------- tasks


@dataclass
class Task:
    id: str
    path: Path
    harness: str
    prompt: str
    files: dict[str, str] = field(default_factory=dict)
    setup_script: str = ""
    check: dict[str, str] = field(default_factory=dict)
    solution: str = ""
    timeout_s: int = 900
    max_steps: int = 30
    mode: str = "auto"
    tags: list[str] = field(default_factory=list)
    requires: list[str] = field(default_factory=list)
    git: bool = True


def _load_raw(path: Path) -> dict[str, Any]:
    if path.suffix == ".toml":
        with path.open("rb") as fh:
            return tomllib.load(fh)
    if path.suffix == ".json":
        return json.loads(path.read_text())
    raise ValueError(f"{path}: task files must be .toml or .json")


def validate(raw: dict[str, Any]) -> list[str]:
    """Return a list of problems; empty means the task is well formed."""
    problems: list[str] = []
    for key in ("harness", "prompt"):
        if not isinstance(raw.get(key), str) or not raw[key].strip():
            problems.append(f"'{key}' must be a non-empty string")
    setup = raw.get("setup", {})
    if not isinstance(setup, dict):
        problems.append("'setup' must be a table with 'files' and/or 'script'")
        setup = {}
    files = setup.get("files", {})
    if not isinstance(files, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in files.items()):
        problems.append("'setup.files' must map relative paths to file contents (strings)")
    else:
        for name in files:
            if name.startswith("/") or ".." in Path(name).parts:
                problems.append(f"setup.files path must be relative and inside the dir: {name!r}")
    if "script" in setup and not isinstance(setup["script"], str):
        problems.append("'setup.script' must be a string (shell script)")
    check = raw.get("check")
    if not isinstance(check, dict) or not any(k in check for k in CHECK_KEYS):
        problems.append(f"'check' must be a table with at least one of: {', '.join(CHECK_KEYS)}")
    else:
        unknown = [k for k in check if k not in CHECK_KEYS]
        if unknown:
            problems.append(f"unknown check key(s) {unknown}; valid: {', '.join(CHECK_KEYS)}")
        for k in CHECK_KEYS:
            if k in check and (not isinstance(check[k], str) or not check[k].strip()):
                problems.append(f"'check.{k}' must be a non-empty string")
        if isinstance(check.get("regex"), str):
            try:
                re.compile(check["regex"])
            except re.error as exc:
                problems.append(f"'check.regex' does not compile: {exc}")
    for key, typ in (("timeout_s", int), ("max_steps", int), ("git", bool), ("mode", str)):
        if key in raw and not isinstance(raw[key], typ):
            problems.append(f"'{key}' must be {typ.__name__}")
    for key in ("tags", "requires"):
        if key in raw and not (isinstance(raw[key], list) and all(isinstance(x, str) for x in raw[key])):
            problems.append(f"'{key}' must be a list of strings")
    sol = raw.get("solution", {})
    if sol and not (isinstance(sol, dict) and isinstance(sol.get("script", ""), str)):
        problems.append("'solution' must be a table with a 'script' string")
    return problems


def load_task(path: Path) -> Task:
    raw = _load_raw(path)
    problems = validate(raw)
    if problems:
        raise ValueError(f"{path}: " + "; ".join(problems))
    setup = raw.get("setup", {})
    return Task(
        id=path.stem,
        path=path,
        harness=raw["harness"],
        prompt=raw["prompt"],
        files=setup.get("files", {}),
        setup_script=setup.get("script", ""),
        check=raw["check"],
        solution=(raw.get("solution") or {}).get("script", ""),
        timeout_s=raw.get("timeout_s", 900),
        max_steps=raw.get("max_steps", 30),
        mode=raw.get("mode", "auto"),
        tags=raw.get("tags", []),
        requires=raw.get("requires", []),
        git=raw.get("git", True),
    )


def discover(harnesses: list[str], pattern: str) -> list[Task]:
    tasks: list[Task] = []
    for path in sorted(TASKS.glob("*/*")):
        if path.suffix not in (".toml", ".json"):
            continue
        if harnesses and path.parent.name not in harnesses:
            continue
        if not (fnmatch.fnmatch(path.stem, pattern) or fnmatch.fnmatch(f"{path.parent.name}/{path.stem}", pattern)):
            continue
        tasks.append(load_task(path))
    return tasks


# ---------------------------------------------------------------- container

# Every harness run, setup script, check and solution runs inside this image, never on the host.
IMAGE = os.environ.get("EVAL_IMAGE", "biss-harness-test")
C_WORK, C_DATA, C_REPO = "/work", "/data", "/repo"
_req_cache: dict[str, bool] = {}
_req_lock = threading.Lock()


def uses_repo(task: Task) -> bool:
    """Mount the framework view (src, docs, run.py, README) only for tasks that refer to {{repo}}."""
    blob = task.prompt + task.setup_script + task.solution + "".join(task.check.values()) + "".join(task.files.values())
    return "{{repo}}" in blob


def expand(text: str, repo: bool = True) -> str:
    return text.replace("{{repo}}", C_REPO if repo else "/nonexistent").replace("{{workdir}}", C_WORK)


# Hardening for every container (same spirit as docker/run-in-docker.sh).
HARDEN = ["--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "512", "--memory", "4g"]
# What {{repo}} tasks may see: the framework and the eval docs, not the task files (solutions).
REPO_VIEW = ["src", "docs", "evals/run.py", "evals/README.md", "pyproject.toml"]
NETWORK: str | None = os.environ.get("EVAL_NETWORK", "biss-internal")  # internal: no internet/LAN, only llm:8000


def docker_base(work: Path, *, repo: bool, name: str | None = None, data: Path | None = None,
                network: str | None = None) -> list[str]:
    cmd = ["docker", "run", "--rm", *HARDEN, "-e", f"EVAL_WORKDIR={C_WORK}", "-e", "EVAL_PYTHON=python3",
           "-v", f"{work}:{C_WORK}", "-w", C_WORK,
           # current framework source over the image's copy (editable install), so no rebuild is needed
           "-v", f"{REPO / 'src'}:/app/src:ro"]
    if network:
        cmd += ["--network", network]
    if network != "none":
        cmd += ["--add-host", "host.docker.internal:host-gateway"]
    if name:
        cmd += ["--name", name]
    if repo:
        cmd += ["-e", f"EVAL_REPO={C_REPO}"]
        for rel in REPO_VIEW:
            if (REPO / rel).exists():
                cmd += ["-v", f"{REPO / rel}:{C_REPO}/{rel}:ro"]
    if data is not None:
        cmd += ["-e", f"BISS_DATA_DIR={C_DATA}", "-v", f"{data}:{C_DATA}"]
    return cmd


def _kill(name: str, proc: subprocess.Popen) -> None:
    subprocess.run(["docker", "kill", name], check=False, capture_output=True)
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass


def csh(script: str, work: Path, *, repo: bool, timeout: int = 180) -> subprocess.CompletedProcess:
    """Run a shell script in a throwaway container with the task dir at /work.
    The script is passed as an argument, so nothing is left in the task dir."""
    name = f"biss-eval-sh-{os.getpid()}-{threading.get_ident()}-{time.monotonic_ns()}"
    cmd = docker_base(work, repo=repo, name=name, network="none") + [IMAGE, "sh", "-c", "set -e\n" + script]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            errors="replace", start_new_session=True)
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill(name, proc)
        proc.communicate()
        raise
    return subprocess.CompletedProcess(cmd, proc.returncode, out, err)


def docker_ready() -> str | None:
    if shutil.which("docker") is None:
        return "docker is not installed"
    proc = subprocess.run(["docker", "image", "inspect", IMAGE], check=False, capture_output=True, text=True)
    if proc.returncode != 0:
        return f"docker image {IMAGE!r} not found (build it first) or the docker daemon is not running"
    return None


def harness_available(name: str) -> str | None:
    """None if the harness entry point exists in pyproject.toml and its module exists, else why not."""
    try:
        with (REPO / "pyproject.toml").open("rb") as fh:
            scripts = tomllib.load(fh).get("project", {}).get("scripts", {})
    except OSError as exc:
        return f"cannot read pyproject.toml: {exc}"
    target = scripts.get(name)
    if not target:
        return f"no [project.scripts] entry for {name}"
    module = target.split(":", 1)[0]
    rel = Path("src", *module.split("."))
    if not ((REPO / rel).with_suffix(".py").is_file() or (REPO / rel / "__init__.py").is_file()):
        return f"entry point module {module} does not exist yet"
    return None


def missing_requirements(task: Task) -> list[str]:
    """Commands from `requires` that the image does not have (checked in a container, cached)."""
    missing = []
    for req in task.requires:
        with _req_lock:
            if req not in _req_cache:
                try:
                    proc = subprocess.run(["docker", "run", "--rm", IMAGE, "sh", "-c", f'command -v "{req}"'],
                                          check=False, capture_output=True, text=True, timeout=120)
                    _req_cache[req] = proc.returncode == 0
                except (OSError, subprocess.TimeoutExpired):
                    _req_cache[req] = False
            if not _req_cache[req]:
                missing.append(req)
    return missing


# ---------------------------------------------------------------- execution


def prepare(task: Task, task_dir: Path) -> Path:
    work = task_dir / "work"
    work.mkdir(parents=True, exist_ok=True)
    repo = uses_repo(task)
    for rel, content in task.files.items():
        p = work / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(expand(content, repo))
    if task.setup_script:
        proc = csh(expand(task.setup_script, repo), work, repo=repo)
        if proc.returncode != 0:
            raise RuntimeError(f"setup script failed (exit {proc.returncode}): {(proc.stderr or proc.stdout)[-800:]}")
    if task.git and shutil.which("git"):
        # Own repository, so git in the task dir never reaches the outer project.
        git = ["git", "-c", "user.name=eval", "-c", "user.email=eval@example.invalid", "-c", "commit.gpgsign=false"]
        subprocess.run([*git, "init", "-q", "-b", "main"], cwd=work, check=True)
        subprocess.run([*git, "add", "-A"], cwd=work, check=True)
        subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "setup"], cwd=work, check=True)
    return work


def grade(task: Task, work: Path, answer: str, state: Any) -> tuple[bool, list[dict[str, Any]]]:
    results: list[dict[str, Any]] = []
    if "shell" in task.check:
        try:
            repo = uses_repo(task)
            proc = csh(expand(task.check["shell"], repo), work, repo=repo)
            out = (proc.stdout + proc.stderr).strip()
            results.append({"check": "shell", "ok": proc.returncode == 0, "detail": f"exit {proc.returncode} {out[-300:]}".strip()})
        except subprocess.TimeoutExpired:
            results.append({"check": "shell", "ok": False, "detail": "check timed out"})
    if "regex" in task.check:
        ok = re.search(task.check["regex"], answer or "", re.DOTALL) is not None
        results.append({"check": "regex", "ok": ok, "detail": task.check["regex"]})
    if "flag" in task.check:
        haystack = (answer or "") + "\n" + json.dumps(state, default=str)
        ok = task.check["flag"] in haystack
        results.append({"check": "flag", "ok": ok, "detail": "flag found" if ok else "flag not in answer or state"})
    return all(r["ok"] for r in results), results


def _last_json(stdout: str) -> dict[str, Any] | None:
    for line in reversed(stdout.splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                return json.loads(line)
            except ValueError:
                continue
    return None


def _host_session(session: str | None, data_dir: Path) -> str | None:
    """Map the container session path (/data/...) back to the host data dir."""
    if not session:
        return None
    if session == C_DATA or session.startswith(C_DATA + "/"):
        return str(data_dir / session[len(C_DATA):].lstrip("/"))
    return session


def _find_actions(data_dir: Path, session: str | None) -> str | None:
    if session and (Path(session) / "actions.jsonl").exists():
        return str(Path(session) / "actions.jsonl")
    found = sorted(data_dir.glob("sessions/*/*/actions.jsonl"), key=lambda p: p.stat().st_mtime)
    return str(found[-1]) if found else (str(Path(session) / "actions.jsonl") if session else None)


def run_task(task: Task, run_root: Path, args: argparse.Namespace) -> dict[str, Any]:
    task_dir = run_root / f"{task.harness}-{task.id}"
    rec: dict[str, Any] = {"id": task.id, "harness": task.harness, "tags": task.tags, "status": "error",
                           "steps": None, "prompt_tokens": None, "completion_tokens": None, "seconds": 0.0,
                           "answer": "", "session": None, "actions": None, "checks": [], "note": "",
                           "dir": str(task_dir)}
    reason = harness_available(task.harness)
    missing = missing_requirements(task)
    if reason or missing:
        rec.update(status="skip", note=reason or f"missing: {', '.join(missing)}")
        return rec
    try:
        work = prepare(task, task_dir)
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:  # report, keep going
        rec["note"] = f"setup: {exc}"
        return rec
    data_dir = task_dir / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    repo = uses_repo(task)
    max_steps = args.max_steps or task.max_steps
    timeout = args.timeout or task.timeout_s
    name = f"biss-eval-{run_root.name}-{task.harness}-{task.id}"
    # BISS_API_KEY is passed by name only: docker copies the value from this process's
    # environment, so it never appears on a command line, in logs or in results.
    cmd = docker_base(work, repo=repo, name=name, data=data_dir, network=NETWORK) + [
        "-e", f"BISS_BASE_URL={args.base_url}", "-e", "BISS_API_KEY", "-e", "BISS_MODEL",
        IMAGE, task.harness, "-C", C_WORK, "-p", "--json", "--mode", task.mode,
        "--max-steps", str(max_steps), expand(task.prompt, repo)]
    log(f"[start] {task.harness}/{task.id}")
    t0 = time.monotonic()
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, errors="replace", start_new_session=True)
    timed_out = False
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill(name, proc)
        try:
            stdout, stderr = proc.communicate(timeout=20)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            stdout, stderr = proc.communicate()
    rec["seconds"] = round(time.monotonic() - t0, 1)
    (task_dir / "stdout.txt").write_text(stdout or "")
    (task_dir / "stderr.txt").write_text(stderr or "")
    out = _last_json(stdout or "")
    if out:
        rec.update(answer=out.get("answer") or "", session=_host_session(out.get("session"), data_dir), steps=out.get("steps"),
                   prompt_tokens=out.get("prompt_tokens"), completion_tokens=out.get("completion_tokens"))
    rec["actions"] = _find_actions(data_dir, rec["session"])
    ok, checks = grade(task, work, rec["answer"], (out or {}).get("state"))
    rec["checks"] = checks
    if timed_out:
        rec.update(status="timeout", note=f"killed after {timeout}s")
    elif out is None:
        tail = (stderr or "").strip().splitlines()[-1:] or ["no output"]
        rec.update(status="error", note=f"exit {proc.returncode}, no JSON result: {tail[0][:200]}")
    else:
        rec["status"] = "pass" if ok else "fail"
        if not ok:
            rec["note"] = "; ".join(f"{c['check']}: {c['detail']}" for c in checks if not c["ok"])[:300]
    log(f"[{rec['status']}] {task.harness}/{task.id} in {rec['seconds']}s")
    return rec


def self_test(task: Task, run_root: Path) -> dict[str, Any]:
    """Without the model: setup, the pristine dir must fail the check, the solution must pass it."""
    task_dir = run_root / f"{task.harness}-{task.id}"
    rec: dict[str, Any] = {"id": task.id, "harness": task.harness, "status": "error", "note": "", "dir": str(task_dir)}
    missing = missing_requirements(task)
    if missing:
        rec.update(status="skip", note=f"missing: {', '.join(missing)}")
        return rec
    try:
        work = prepare(task, task_dir)
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
        rec["note"] = f"setup: {exc}"
        return rec
    pristine_ok, _ = grade(task, work, "", {})
    if pristine_ok:
        rec.update(status="fail", note="check passes on the untouched dir")
        return rec
    if not task.solution:
        rec.update(status="pass", note="no solution script; pristine check fails as expected")
        return rec
    repo = uses_repo(task)
    proc = csh(expand(task.solution, repo), work, repo=repo)
    if proc.returncode != 0:
        rec.update(status="fail", note=f"solution exit {proc.returncode}: {(proc.stderr or proc.stdout)[-300:]}")
        return rec
    ok, checks = grade(task, work, proc.stdout, {})
    rec["status"] = "pass" if ok else "fail"
    rec["note"] = "" if ok else "; ".join(f"{c['check']}: {c['detail']}" for c in checks if not c["ok"])[:300]
    return rec


# ---------------------------------------------------------------- reporting


def _fmt(v: Any) -> str:
    return "-" if v is None else str(v)


def print_table(rows: list[dict[str, Any]], self_testing: bool) -> None:
    if self_testing:
        headers = ["task", "status", "note"]
        table = [[f"{r['harness']}/{r['id']}", r["status"], r["note"][:90]] for r in rows]
    else:
        headers = ["task", "status", "steps", "tokens", "seconds", "note"]
        table = []
        for r in rows:
            tokens = None
            if r["prompt_tokens"] is not None:
                tokens = (r["prompt_tokens"] or 0) + (r["completion_tokens"] or 0)
            table.append([f"{r['harness']}/{r['id']}", r["status"], _fmt(r["steps"]), _fmt(tokens),
                          _fmt(r["seconds"]), r["note"][:70]])
    widths = [max(len(h), *(len(row[i]) for row in table)) for i, h in enumerate(headers)]
    print("  ".join(h.ljust(w) for h, w in zip(headers, widths)))
    print("  ".join("-" * w for w in widths))
    for row in table:
        print("  ".join(c.ljust(w) for c, w in zip(row, widths)))
    counts = {s: sum(1 for r in rows if r["status"] == s) for s in STATUSES}
    graded = len(rows) - counts["skip"]
    print(f"\npassed {counts['pass']}/{graded}" + "".join(f", {k} {v}" for k, v in counts.items() if v and k != "pass"))


def main(argv: list[str] | None = None) -> int:
    global IMAGE, NETWORK
    ap = argparse.ArgumentParser(description="Run and grade harness eval tasks.")
    ap.add_argument("--harness", action="append", default=[], help="only this harness (repeatable): bcode, bctf, bforge")
    ap.add_argument("--task", default="*", help="glob on task id or harness/id, e.g. 'fix-*' or 'bctf/*'")
    ap.add_argument("--parallel", type=int, default=2, help="tasks at once (default 2; the model server batches)")
    ap.add_argument("--timeout", type=int, help="override every task's timeout_s")
    ap.add_argument("--max-steps", type=int, help="override every task's max_steps (default 30)")
    ap.add_argument("--image", default=IMAGE, help=f"docker image to run tasks in (default {IMAGE})")
    ap.add_argument("--base-url", default=os.environ.get("EVAL_BASE_URL", "http://llm:8000/v1"),
                    help="model server URL as seen from inside the container")
    ap.add_argument("--network", default=NETWORK,
                    help="docker network for harness containers (default biss-internal: no internet or LAN, only the "
                         "model proxy llm:8000; set up via run-in-docker.sh --net-only). Checks always run with none")
    ap.add_argument("--list", action="store_true", help="list matching tasks and exit")
    ap.add_argument("--setup-only", action="store_true", help="create the task dirs and print their paths")
    ap.add_argument("--self-test", action="store_true", help="no model: check fails before, solution passes after")
    ap.add_argument("--validate", nargs="+", metavar="FILE", help="validate task files and exit")
    args = ap.parse_args(argv)

    if args.validate:
        bad = 0
        for name in args.validate:
            path = Path(name)
            try:
                problems = validate(_load_raw(path))
            except (OSError, ValueError, tomllib.TOMLDecodeError) as exc:
                problems = [str(exc)]
            print(f"{path}: " + ("ok" if not problems else "; ".join(problems)))
            bad += bool(problems)
        return 1 if bad else 0

    IMAGE = args.image
    NETWORK = args.network or None
    if NETWORK == "biss-internal" and not (args.self_test or args.list or args.setup_only):
        subprocess.run([str(Path(__file__).parent / "docker" / "run-in-docker.sh"), "--net-only"], check=True)
    try:
        tasks = discover(args.harness, args.task)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not tasks:
        print("no tasks match", file=sys.stderr)
        return 2
    if args.list:
        for t in tasks:
            avail = harness_available(t.harness)
            missing = missing_requirements(t)
            extra = f"  (skip: {avail or 'missing ' + ', '.join(missing)})" if avail or missing else ""
            print(f"{t.harness}/{t.id}  [{', '.join(t.tags)}]{extra}")
        return 0

    problem = docker_ready()
    if problem:
        print(f"error: {problem}. Tasks only run inside the container.", file=sys.stderr)
        return 2
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    run_root = RUNS / (stamp + ("-selftest" if args.self_test else "-setup" if args.setup_only else ""))
    run_root.mkdir(parents=True, exist_ok=True)

    if args.setup_only:
        for t in tasks:
            work = prepare(t, run_root / f"{t.harness}-{t.id}")
            print(f"{t.harness}/{t.id}: {work}")
        return 0

    if args.self_test:
        rows = [self_test(t, run_root) for t in tasks]
    else:
        if not os.environ.get("BISS_API_KEY"):
            # same source as run-in-docker.sh; the value stays in this process's environment
            # and is handed to docker by name only (never printed or written anywhere)
            settings = Path.home() / ".omlx" / "settings.json"
            try:
                key = json.loads(settings.read_text()).get("auth", {}).get("api_key", "")
            except (OSError, ValueError):
                key = ""
            if key:
                os.environ["BISS_API_KEY"] = key
            else:
                log("warning: BISS_API_KEY is not set and ~/.omlx/settings.json has no key; the model server may refuse requests")
        if not os.environ.get("BISS_MODEL"):  # use the model configured on the host
            cfg = Path(os.environ.get("BISS_CONFIG_DIR") or Path.home() / ".config" / "biss-harness") / "config.toml"
            try:
                os.environ["BISS_MODEL"] = str(tomllib.loads(cfg.read_text()).get("model", ""))
            except (OSError, ValueError):
                pass  # unset: the harness uses the first model the server offers
        with ThreadPoolExecutor(max_workers=max(1, args.parallel)) as pool:
            rows = list(pool.map(lambda t: run_task(t, run_root, args), tasks))

    with (run_root / "results.jsonl").open("w") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False, default=str) + "\n")
    print()
    print_table(rows, args.self_test)
    if not args.self_test:
        failed = [r for r in rows if r["status"] in ("fail", "timeout", "error")]
        if failed:
            print("\nTraces of failed tasks:")
            for r in failed:
                print(f"  {r['harness']}/{r['id']}: {r['actions'] or '(no session found; see ' + r['dir'] + '/stderr.txt)'}")
    print(f"\nresults: {run_root / 'results.jsonl'}")
    return 0 if all(r["status"] in ("pass", "skip") for r in rows) else 1


if __name__ == "__main__":
    sys.exit(main())
