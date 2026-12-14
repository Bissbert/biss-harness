# The terminal app every harness gets

Everything here lives in the terminal layer (`app.py`, `commands.py`, `ui.py`, `tui/`,
`settings.py`, `extensions.py`, `checkpoints.py`). None of it adds a single token to what the
model sees: the system prompt, tool schemas and the first user message are byte-identical with
or without it (checked by comparing rendered prompts before and after). A harness gets all of
it by calling `run(profile)`; nothing to wire up.

The two things that do talk to the model are things you ask for explicitly: `/undo` and
`/rewind … files` add a one-line note to your next message so the model knows its file changes
were reverted, and `!cmd` shares a command's output (use `!!cmd` to keep it local).

## Typing

| Key / input        | What it does                                                            |
|--------------------|-------------------------------------------------------------------------|
| `Tab`              | complete `/commands`, their arguments, `@paths` (fuzzy), `/cd` folders  |
| `→` / `End`        | accept the grey suggestion from history                                 |
| `Ctrl-R`           | search history (kept per harness)                                       |
| `Shift-Tab`        | cycle permission mode: ask → auto-edit → auto → yolo                    |
| `Esc Esc`          | edit your last message (the turn is rewound when you send it)           |
| `Ctrl-J` / `Alt-Enter` | new line                                                            |
| `Ctrl-X Ctrl-E`    | edit the input in `$EDITOR`                                             |
| `Ctrl-O`           | page the last tool output in full                                       |
| `Ctrl-C`           | clear the input; on an empty line press twice to quit                   |
| paste              | large pastes collapse to `[paste #1 · 40 lines]` and expand on send     |

The input is coloured as you type: known commands, unknown commands (red), `@mentions`, `!shell`.

While the model works:

- `Esc` (or `Ctrl-C`) stops the turn.
- You can keep typing. Lines you finish with Enter are queued and sent after the turn, a half
  typed line comes back in the prompt. The live area shows what is queued. If you stopped the
  turn with Esc, or it asked you something, queued lines are not sent: they come back in the prompt
  for you to check, since you may have typed them as an answer.

## Status bar

<p><img alt="The status bar: harness, effort, permission mode, sandbox, context use, tokens per second, working directory and git branch" src="assets/statusbar.svg" width="100%"></p>

harness · effort · mode (`⇧⇥` to change) · sandbox · context use bar · tokens/s · cwd and git
branch · `server down` when the model server stops answering (polled every 20 s while you type,
never during a turn).

## Slash commands

`/help [cmd]` lists them grouped. Built-ins every harness has:

| Group               | Commands |
|---------------------|----------|
| session             | `/clear` `/rewind [N] [both\|chat\|files]` `/resume [id]` `/sessions` `/rename` `/fork` `/export [md\|html] [path]` `/exit` |
| model & permissions | `/effort` `/mode` `/sandbox` `/approvals [rm key\|clear]` `/think` |
| context             | `/compact [focus]` `/context` `/plan` `/notes` |
| files & output      | `/undo` `/cd` `/allow` `/expand [N]` `/copy [N]` `/jobs [tail\|kill N]` |
| info                | `/help` `/tools` `/skills` `/cost` `/stats` `/time` `/trace [N]` `/theme` `/doctor` `/keys` |

- `/rewind` drops the last N turns (default 1) and, with `both` or `files`, restores the files
  the model wrote since. Your old message comes back in the prompt to edit.
- `/undo` reverts only the model's last file write. Changes made through `bash` are not tracked.
- `/fork` copies the session to a new id and keeps you in the current one; `/resume <id>` to
  switch. Tab after `/resume ` shows titles, turn counts and age.
- `bcode -c` continues the newest session started in the current folder.

Harnesses add their own (bctf `/scope /flagfmt /findings /flags /setup`, bsoc `/scope /siem
/findings /iocs /setup`, bforge `/check`). Your own commands come from Markdown files:

```
~/.config/biss-harness/commands/review.md          # every harness
~/.config/biss-harness/commands/code/review.md     # bcode only
<project>/.biss/commands/review.md                # this project
```

```markdown
description: review a file for bugs
Review $ARGUMENTS for correctness bugs. Report only real problems.
```

`/review src/auth.py` then sends that text. A user command never replaces a built-in.

## Approvals

When asked to approve a shell command you can answer:

| Key | Meaning |
|-----|---------|
| `y` / `n` | once / refuse |
| `a`       | allow this kind of action for the session |
| `p`       | allow commands starting with the offered prefix (e.g. `pytest`) for the session |
| `P`       | the same, saved for this project |
| `A`       | always allow this tool in this project (not for bash) |
| `e`       | edit the command, then run your version |
| any text  | refuse and tell the model why ("use uv run instead") |

Enter alone does nothing: an approval needs a real answer. Keys typed before the question appears
never answer it. Unread ones are discarded; ones already captured as type-ahead stay queued for
your next prompt.

A prefix never matches a command containing `; & | ` `` ` `` `< > $(` or a newline, so
`pytest; rm -rf ~` is asked about even when `pytest` is allowed. Project approvals are stored in
`~/.local/share/biss-harness/projects/`, never in the repository, so a cloned repo cannot
pre-approve anything. `/approvals` lists and removes them.

## Settings

`~/.config/biss-harness/settings.toml`, then `settings-<harness>.toml`, then
`<project>/.biss/settings.toml` (which may only set display keys).

```mermaid
flowchart LR
    U[settings.toml<br/>every harness] --> H[settings-code.toml<br/>one harness] --> P[".biss/settings.toml<br/>this project, display keys only"] --> E([what the session uses])
```

```toml
theme = "bissbert"            # default | bissbert | bissbert-light | mono
vi_mode = false
diff_style = "split"          # unified | split
tool_lines = 6                # tool output lines shown before "+N lines"
show_turn_stats = true        # "✻ done in 12s · 4 steps"
link_scheme = "vscode"        # off | file | vscode | cursor | zed (clickable paths)
notify = "desktop"            # off | bell | desktop | both
notify_after = 20             # seconds a turn must take before it notifies
paste_collapse_lines = 8
herdr = true                  # report working/idle/blocked to Herdr
terminal_title = true
health_check = true

[keys]                        # prompt_toolkit key names
expand = "c-o"
cycle_mode = "s-tab"
edit_last = "escape escape"
newline = "c-j"

[[hooks]]                     # user settings only
event = "file_written"        # file_written | turn_end | tool_end | session_start | session_end
match = "*.py"
command = "ruff format {path}"    # {path} is shell-quoted; also $BISS_HOOK_PATH
timeout = 30
```

A value of the wrong type is ignored with a warning at start-up. `/doctor` checks the model
server, helper tools, the macOS sandbox, every config file and the data dir.

## Launcher

```sh
biss                    # pick a harness
biss code -c            # same as bcode -c
biss list
biss completions zsh > ~/.zfunc/_biss    # completion for biss and every b<name>
```

A harness in another package appears in `biss` once installed if it declares

```toml
[project.entry-points."biss_harness.harnesses"]
words = "my_pkg.words:profile"
```

## Herdr

Inside a Herdr pane the harness reports `working`, `blocked` (waiting for your approval) and
`idle` to Herdr, so the sidebar shows its state without screen scraping.

## For harness authors

`Command` takes optional fields for the terminal only:

```python
Command("scope", "show/edit in-scope targets", c_scope,
        usage="[add|rm|clear] [entry…]",
        args=scope_args,          # list of words, or fn(agent, text) -> [(value, meta)]
        aliases=["sc"], category="targets", hidden=False)
```

Events (`agent.events.on(name, fn)`): `turn_start`, `turn_end`, `tool_start`, `tool_end`,
`before_write`, `file_written`, `confirm`, `confirm_done`, `allow_saved`. Handlers run in the terminal process; a failing
handler is logged and never breaks the turn.

## Known limits

- File edits made through `bash` (sed, scripts) are not checkpointed; `/undo` covers
  `write_file` and `edit_file`.
- Stopping with `Esc` relies on the terminal sending a lone Esc byte; inside some multiplexers
  with a long escape timeout, use `Ctrl-C`.
- History search is per harness, not per project.
