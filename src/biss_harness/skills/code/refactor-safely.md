---
name: refactor-safely
description: Rename, move or restructure code without changing behaviour: tests green before, between and after steps.
---
# Refactor safely

## When
- Rename a function/class/module, extract a function, split a file, remove duplication.
- Any change that should not alter behaviour.

## Method
1. Baseline: `run_checks(which="all")`. If it is not green, report that before changing anything.
2. Find every use, including strings and docs:
   `grep(pattern="\bold_name\b")` and `grep(pattern="old_name", glob="*.{md,toml,json,cfg,yaml}")`.
   Note the count with notes. Check `__all__`, re-exports in `__init__.py`, entry points in
   pyproject.toml, and dynamic uses (`getattr`, string imports, CLI names).
3. Plan with todo: one step per file group, smallest steps first.
4. Change one step at a time with edit_file (`replace_all=true` only after reading the file).
   For moves, create the new file with write_file and edit imports; do not use `mv`/`git mv`
   (they need approval); remove the old file only if the task asks.
5. After each step run the tests (`run_checks(which="test")`). Red means undo or fix that step
   before the next one.
6. Re-grep for the old name: zero hits expected (except changelogs or deliberate aliases).
7. Final `run_checks(which="all")` and `git(action="diff")` to review: the diff should only
   contain the refactor.

## Cheat-sheet
- `grep(pattern="\bname\b", path="src")`  word-boundary search
- `rg -l "\bname\b" | wc -l`  how many files still mention it
- `python3 -c "import pkg.mod"`  quick import check after moves
- keep a deprecated alias (`old_name = new_name`) only if the task says the API is public

## Don't
| Don't | Instead |
|---|---|
| Mix behaviour changes into a refactor | Do the refactor, verify, then change behaviour separately |
| Rename with blind sed over the tree | grep, read, then edit_file per file |
| Reformat untouched code | Keep the diff to the refactor only |
| Skip tests between steps | Run them after each step |

## Done when
- [ ] old name has no remaining references (grep shows 0)
- [ ] tests and lint pass, same as the baseline
- [ ] diff reviewed, contains no unrelated changes
