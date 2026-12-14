---
name: small-model-prompting
description: Write system prompts, reminders and error texts that a small local model (about 3B active) follows reliably.
---
# Small-model prompting

## When
- Writing or fixing a harness system prompt, playbook, tool description or error message.
- Evals show the model ignoring rules, looping, stopping early or never stopping.

## Method
1. Keep the system prompt short (20-50 lines) and stable for the whole session. Put changing
   state (plan, scope, findings, environment) in user turns or the first-message intro
   (`Profile.intro`), never in the system prompt: the server reuses the cached prefix.
2. History is append-only. Add reminders as new user messages or appended to the last tool
   result, never by editing earlier messages. Only compaction rewrites history.
3. Structure: one-line role; `# How to work` as a numbered method (5-7 steps, each an action);
   `# Rules` as short bullets; an explicit done criterion ("Finish with: what changed, how it
   was verified, what is open").
4. Show, do not describe: one concrete example call or output beats three adjectives.
   `edit_file(path="a.py", old_text="x = 1", new_text="x = 2")` instead of "edit precisely".
5. Name tools exactly as they are registered, with their real argument names.
6. Error and refusal messages name the fix: "unknown argument 'file'. Valid arguments: path,
   offset, limit". "[harness policy, not a defence of the target] ... choose a different approach."
7. Plan for the failure modes the loop already handles and keep them: empty or thinking-only
   reply -> nudge (max 2); length cut -> "continue where it stopped"; same call twice with same
   result -> refuse; step budget used -> one wrap-up turn that may only record and summarise.
8. Give distinct end states the model can reach: done, blocked (say why), needs user.
9. Change one prompt element at a time and re-run the evals (load_skill("eval-driven-iteration")).

## Wording rules
- Plain imperative sentences. One idea per bullet.
- No ALL CAPS, no "IMPORTANT", no stacked bold. Emphasis spam lowers attention to everything.
- Prefer "Do X" over "Don't do Y"; when you prohibit, give the alternative.
- Numbers instead of vague words: "3-7 steps", "max ~300 words", "after 2 failures".
- For classifier or extraction calls: demand a strict JSON object with named keys and allowed
  values, parse it leniently, and fall back on a safe default when parsing fails.

## Don't
| Don't | Instead |
|---|---|
| Put date, plan or file lists in the system prompt | Put them in the intro or a reminder message |
| Rewrite old messages to inject state | Append a reminder |
| Long essays on philosophy and tone | A numbered method and a done criterion |
| Several personas or roles in one prompt | One role per harness |
| Generic errors ("invalid input") | Say what was wrong and what to call instead |

## Done when
- [ ] system prompt under ~50 lines, no session-dependent content
- [ ] method numbered, done criterion explicit, tools named exactly
- [ ] evals re-run after the change and compared with the previous run
