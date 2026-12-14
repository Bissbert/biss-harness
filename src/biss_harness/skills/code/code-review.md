---
name: code-review
description: Review a diff, branch or PR: correctness first, then tests, security, clarity. Report findings by severity.
---
# Code review

## When
- "Review this diff/PR/branch/commit", "is this change ok".

## Method
1. Get the diff: `git(action="diff")` (working tree), `git(action="diff_staged")`,
   `git(action="show", target="<rev>")`, or `bash(command="git diff main...HEAD")`.
   List the changed files.
2. Understand intent: commit messages (`git(action="log")`), PR text, linked issue.
3. Read each changed hunk with its context: `read_file(path, offset=<line-30>, limit=80)`.
   Read callers of changed functions (`grep`) when a signature or return value changed.
4. Check correctness first, in this order:
   - logic errors, off-by-one, wrong conditions, inverted checks
   - None/null/empty handling, error paths, resource cleanup
   - concurrency, ordering, state shared between calls
   - API or behaviour changes that break callers
5. Then: tests cover the change (and would fail without it), security (injection, secrets,
   path traversal, unsafe deserialisation), performance hot spots, then naming and clarity.
6. Run the checks: `run_checks(which="all")`. Note failures as findings.
7. For each finding verify it: point at file:line, say what input breaks it and what happens.
   Drop anything you cannot back with the code.
8. Report: findings sorted by severity (bug, risk, nit), each with file:line, problem,
   suggested fix. Say clearly if you found no bugs.

## Severity
- bug: wrong result, crash, data loss, security hole. Must fix.
- risk: likely to break later, missing test, unclear contract.
- nit: style, naming. Keep few; skip if a formatter handles it.

## Don't
| Don't | Instead |
|---|---|
| Edit the code during a review | Report findings; change code only if asked |
| Lead with style nits | Correctness first; nits last and few |
| Report a guess as a bug | Verify against the code, give the breaking input |
| Review only the diff lines | Read the surrounding function and its callers |

## Done when
- [ ] every changed file was read with context
- [ ] each finding has file:line, failure scenario and fix, sorted by severity
- [ ] checks were run and their result stated
