---
name: git-workflow
description: Branches and commits: inspect state, small focused commits, clear messages, never rewrite history unasked.
---
# Git workflow

## When
- Asked to commit, branch, prepare changes for review, or understand history.

## Method
1. Inspect: `git(action="status")`, `git(action="diff")`, `git(action="log")`. Know the branch
   and what is staged before acting.
2. Branch if on main/master and asked to commit new work:
   `bash(command="git switch -c fix/short-name")`. Names: `feat/...`, `fix/...`, `chore/...`.
3. Commit only when the user asked. Stage explicit paths, not everything:
   `bash(command="git add src/a.py tests/test_a.py")`, then check `git(action="diff_staged")`.
4. One logical change per commit. Tests and lint pass before committing (`run_checks`).
5. Message: imperative subject up to ~60 chars, blank line, body says why.
   `bash(command="git commit -m 'Fix off-by-one in pager' -m 'Last page was skipped when ...'")`
6. Report the commit hash (`git(action="log")`) and what is left uncommitted.

## Message rules
- Subject: "Add", "Fix", "Remove", "Refactor" + what. No trailing period.
- Body: why, and anything a reviewer must know. Reference issues if given (`Fixes #12`).
- No tool attribution, no generated-by footers, no co-author trailers unless the user asks.

## Cheat-sheet
- `git log --oneline --graph -15`  recent history
- `git diff main...HEAD --stat`  what this branch changes
- `git blame -L 40,60 file`  who changed these lines (or `git(action="blame", target=file)`)
- `git stash list`  check for stashed work before switching branches
- `git restore --staged file`  unstage without losing changes

## Don't
| Don't | Instead |
|---|---|
| `git push`, `reset --hard`, `rebase`, `commit --amend` on shared commits, `branch -D` unasked | Ask first; these rewrite or publish history |
| `git add -A` / `git add .` blindly | Stage the files you changed, check the staged diff |
| Commit secrets, .env, build output | Check `git(action="diff_staged")`; add to .gitignore if asked |
| Commit failing code | Run checks first |
| Mention tools or assistants in messages | Describe the change only |

## Done when
- [ ] only intended files are committed, checks passed before the commit
- [ ] message has an imperative subject and a why
- [ ] no history rewritten and nothing pushed unless asked
