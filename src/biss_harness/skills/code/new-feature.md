---
name: new-feature
description: Add a feature or CLI option: read the code, plan small steps, implement, test, verify end to end.
---
# New feature

## When
- "Add X", "support Y", "new option/endpoint/command".

## Method
1. Restate the requirement in one sentence and list the acceptance checks (input -> expected
   output). If a choice changes the result and is not in the request, ask_user once; otherwise
   decide and say what you assumed.
2. Orient: `repo_map()`, then `grep` for the closest existing feature and read it fully.
   New code should look like it.
3. Plan with todo, 3-7 steps, each one verifiable: e.g. "add parse option", "wire into main",
   "test", "docs/help text".
4. Implement one step, run the relevant check, mark done, next step. Keep functions small,
   reuse existing helpers, match naming and error style.
5. Tests: one per acceptance check plus an edge case (load_skill("write-tests")).
6. Verify end to end the way a user would: run the CLI or call the function, show the output.
   `bash(command="python3 -m pkg --new-flag value")`.
7. Update help text, README or docs only where the feature is user visible.
8. `run_checks(which="all")`, `git(action="diff")` to review, then summarise.

## argparse example
```python
parser.add_argument("--limit", type=int, default=10, help="maximum rows to print")
...
rows = rows[: args.limit]
```
Check: `python3 app.py --help` shows it; `python3 app.py --limit 2` behaves.

## Don't
| Don't | Instead |
|---|---|
| Write the whole feature, then test | One small step, verify, next step |
| Add a dependency for a small need | Use the standard library or what the project already has |
| Leave stubs or "TODO: implement" | Finish the step or leave it out of the plan |
| Change unrelated behaviour or defaults | Keep existing behaviour unless asked |

## Done when
- [ ] every acceptance check was run and its output seen
- [ ] tests added and the full suite and lint pass
- [ ] summary lists files changed, how it was verified, assumptions
