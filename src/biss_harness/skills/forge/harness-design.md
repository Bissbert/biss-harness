---
name: harness-design
description: Plan a new harness: interview the user, then write docs/harnesses/<name>.md (users, tasks, tools, prompt, playbooks, evals).
---
# Harness design

## When
- "Build a harness/agent for X", before writing any profile code.

## Method
1. Interview with ask_user, one question at a time, max 5: who uses it; the 3-5 most common
   tasks with a real example each; what it may touch (files, network, hosts); what done looks
   like; what it must never do. Do not ask what you can decide.
2. Read the framework so the design fits it: `framework(topic="overview")`, `framework(topic="existing")`
   and `framework(topic="tool")`; open `src/biss_harness/profiles/ctf.py` only for a full example.
   Reuse CORE_TOOLS (bash, read_file, edit_file, grep, todo, notes, load_skill ...) before
   inventing tools.
3. Write docs/harnesses/<name>.md (the design doc, DESIGN.md below) with exactly these sections (the eval checks them):
   - `## Users` who, skill level, environment
   - `## Tasks` 3-8 concrete tasks with an example prompt and the expected result each
   - `## Tools` table: name | one job | args | risk (read/write/exec/network) | output bound.
     Aim for 5-15 tools; existing core tools count
   - `## System prompt` draft, under ~40 lines: role, numbered method, rules, done criteria
   - `## Playbooks` names + one-line descriptions, 3-8 of them
   - `## Evals` 8-20 task ideas, each with its check (shell exit 0, answer regex, or flag)
   - `## Safety` permission mode default, sandbox mode, scope, blocked actions, secrets
   - `## Entry point` command name, profile module, `[project.scripts]` line
4. Check every task is reachable with the tools listed, and every tool serves a task.
   Drop tools nobody needs.
5. Show the user a 5-line summary and the path to the design doc. Build only after they agree;
   then `scaffold(kind="harness", name=..., purpose=...)` and `check_harness(name)` after each change
   (or the request said to go ahead).

## Framework facts
- A harness = `Profile(name, title, accent, system_prompt, tools, skill_dirs, commands, intro)`
  from `biss_harness.profile`; `main()` calls `biss_harness.app.run(profile)`.
- Entry point: `bname = "biss_harness.profiles.name:main"` under `[project.scripts]`.
- Playbooks: `src/biss_harness/skills/<group>/<name>.md`, group listed in `skill_dirs`;
  `common` is always included. Format: docs/PLAYBOOK-FORMAT.md.
- Non-interactive run: `bname -C dir -p --json --mode auto "task"`; evals/run.py runs it
  inside the `biss-harness-test` container for each eval task.

## Don't
| Don't | Instead |
|---|---|
| Start coding before DESIGN.md exists | Design first, then build from it |
| Design 30 tools | 5-15, one job each; reuse core tools |
| Several roles or agents on one slow local model | One agent, a small tool surface per role |
| Vague tasks ("help with logs") | A real example input and expected output per task |
| Skip the safety section | Name risk classes, sandbox and what is never allowed |

## Done when
- [ ] DESIGN.md has all eight sections with concrete content
- [ ] every tool has a risk class, every task maps to tools and to at least one eval
- [ ] user saw the summary
