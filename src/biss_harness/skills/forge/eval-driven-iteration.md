---
name: eval-driven-iteration
description: Improve a harness with evals: write 8-20 tasks first, run, read failing traces, change one thing, re-run.
---
# Eval-driven iteration

## When
- New harness, or changing a prompt, tool or playbook. "Make bX better at Y."

## Method
1. Write eval tasks before tuning: 8-20 files in `evals/tasks/<harness>/<id>.toml`, covering the
   common tasks from DESIGN.md plus 2-3 edge cases. Each must be solvable offline in a fresh dir.
2. Validate them without the model: `python3 evals/run.py --harness <h> --self-test` (runs setup,
   checks the pristine dir fails, runs the solution, checks it passes). Format: evals/README.md.
3. Run once to get a baseline: `run_eval(harness="<h>")` (= `python3 evals/run.py --harness <h> --parallel 2`). Every task
   runs in the `biss-harness-test` docker container; never start a harness under test on the host.
   Record pass rate, steps and tokens in `evals/CHANGELOG-<h>.md`.
4. For each failure open the trace printed by the runner: `trace(path="<session or run dir>")`
   (add `full=true` for result excerpts). Classify:
   wrong tool, bad args, loop, gave up early, ran out of steps, wrong answer format, policy block.
5. Change one thing aimed at the most common class: a prompt line, a tool description, an error
   message, a playbook step, or a default. Not several.
6. Re-run the failing tasks first (`--task '<glob>'`), then the full set. Keep the change only if
   the pass rate does not drop. Write one changelog line: date, change, before -> after.
7. Stop when the target pass rate is met or two changes in a row did not help; then rethink.

## Task file
```toml
harness = "bnotes"
prompt = "Add a note 'buy milk' and reply with the number of notes."
timeout_s = 600
tags = ["notes", "basic"]
[setup.files]
"notes.txt" = "first note\n"
[check]
shell = "grep -qx 'buy milk' notes.txt"   # or: regex = "\\b2\\b"  or: flag = "flag{...}"
[solution]
script = "echo 'buy milk' >> notes.txt; echo 2"
```
Optional: `setup.script` (sh, run in the dir), `requires = ["tsc"]` (skip if the image lacks it),
`git = false`. Write negative checks as `if grep -q x f; then exit 1; fi` (checks run with set -e).

## Don't
| Don't | Instead |
|---|---|
| Tune on one hand-run example | A fixed task set, same model and settings each run |
| Change several things between runs | One change, re-run, compare |
| Judge by the final answer alone | Read actions.jsonl of failures |
| Checks that pass on the untouched dir | --self-test proves the check fails before the fix |
| Run the whole suite in parallel on a slow local server | --parallel 2, failing tasks first |
| Run a harness under test directly on the host | Use the runner; it runs each task in docker |

## Done when
- [ ] 8-20 validated tasks exist for the harness
- [ ] baseline and every change logged with pass rate before -> after
- [ ] each kept change improved or held the pass rate
