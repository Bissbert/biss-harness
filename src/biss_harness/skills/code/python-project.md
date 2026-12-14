---
name: python-project
description: Python work with uv, pytest, ruff and type hints: commands, layout, fixing lint and type errors.
---
# Python project

## When
- pyproject.toml, setup.py, requirements.txt or *.py present.
- Lint, format, typing or test-runner questions.

## Method
1. Detect the runner: `uv.lock` -> prefix commands with `uv run`; else plain `python3`, `pytest`,
   `ruff`. `run_checks(which="list")` shows what was detected.
2. Read pyproject.toml: `[project]` (python version, deps), `[tool.ruff]`, `[tool.pytest.ini_options]`,
   `[tool.mypy]`, `[project.scripts]` (CLI entry points).
3. Tests: `pytest -q -x`, one file `pytest -q tests/test_a.py`, one test `-k name`.
4. Lint: `ruff check .`; see what a fix would do with `ruff check . --diff`; apply safe fixes with
   `ruff check . --fix`; format with `ruff format .` only if the project already uses it.
5. Types: `mypy .` or `pyright` if configured. Fix the code, not with `# type: ignore`.
6. After fixes re-run lint and tests; both must be clean.

## Cheat-sheet
- `uv run pytest -q`  tests in the project venv
- `uv run python -c "import pkg; print(pkg.__file__)"`  which package is imported
- `ruff check . --select I --fix`  sort imports
- `ruff rule F401`  explain a rule code
- `python3 -m py_compile file.py`  syntax check
- common ruff codes: F401 unused import, F841 unused variable, E711 `== None`, E712 `== True`,
  E722 bare except, B006 mutable default, UP rules (old syntax), I001 import order
- typing: `list[int]`, `X | None`, `from __future__ import annotations` for forward refs

## Style
- Follow the existing layout (`src/pkg/` or flat). Type hints on new public functions.
- f-strings, pathlib, `if __name__ == "__main__":` for scripts, no print debugging left behind.

## Don't
| Don't | Instead |
|---|---|
| `pip install` or `uv add` without being asked | Ask first; installing needs approval and network |
| Silence lint with `# noqa` or by editing ruff config | Fix the code; noqa only with a stated reason |
| `# type: ignore` to pass the checker | Fix the type or narrow it (isinstance, assert) |
| Run bare `python` when a uv.lock exists | `uv run python ...` |
| Reformat the whole repo | Format only files you changed, if the project formats |

## Done when
- [ ] `ruff check .` clean (or unchanged from baseline) and tests pass
- [ ] type checker passes if the project uses one
- [ ] no new dependencies unless asked
