---
name: debugging
description: Fix a bug or failing test: reproduce, isolate, form one hypothesis, fix the cause, add a regression test.
---
# Debugging

## When
- A test fails, a command crashes, a traceback or wrong output is reported.
- "It worked before" or "it fails sometimes".

## Method
1. Reproduce. Run the failing thing exactly as reported: `run_checks(which="test", args="tests/test_x.py -x")`
   or `bash(command="python3 script.py args")`. Save the exact command with notes. No repro, no fix.
2. Read the error bottom-up. The last frame inside the project (not site-packages) is the start.
   `read_file(path, offset=<line-20>, limit=60)` around that line.
3. Isolate. Shrink the input or test until the failure is small. Use `grep(pattern="def name|name\(")`
   to find callers and definitions. Check recent changes: `git(action="log", target="<file>")`,
   `git(action="diff")`.
4. Write one hypothesis in one sentence: "X is None because Y returns early when Z".
   Test it with the cheapest check: a print, an assert, or `python3 -c "..."`. Keep or drop it.
5. Fix the cause, not the symptom. Smallest edit with edit_file. No broad try/except.
6. Add a regression test that failed before the fix and passes now (load_skill("write-tests")).
7. Re-run the repro command, then the whole suite: `run_checks(which="all")`.
8. Remove debug prints. Report: cause (file:line), fix, test name, commands run.

## Cheat-sheet
- `python3 -X dev -W error script.py`  surface warnings as errors
- `pytest -x -q --lf`  rerun only last failures, stop at first
- `pytest -q -k name -s`  one test, show prints
- `python3 -m pdb -c continue script.py`  stop at the exception
- `git bisect start; git bisect bad; git bisect good <rev>`  find the breaking commit (checks out old revisions: ask first)
- off-by-one suspects: `range(len(x) - 1)`, `<=` vs `<`, slices `[a:b]` exclude b, 0- vs 1-based

## Don't
| Don't | Instead |
|---|---|
| Edit before reproducing | Run the failing command first and save it |
| Change several things at once | One hypothesis, one change, re-run |
| Catch and silence the exception | Fix why it is raised, or handle the specific case |
| Delete or weaken the failing test | Fix the code; change the test only if it is provably wrong, and say so |
| Retry the same fix after it failed twice | Re-read the error and the code, form a new hypothesis |

## Done when
- [ ] the original repro command now passes
- [ ] a regression test exists and the full test suite passes
- [ ] root cause stated with file:line, debug code removed
