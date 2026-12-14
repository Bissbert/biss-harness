---
name: tool-design
description: Design harness tools with @tool: one job, JSON args, lenient parsing, bounded output, a risk class.
---
# Tool design

## When
- Adding or changing a tool in `src/biss_harness/tools/`, or a model keeps misusing one.

## Method
1. One job per tool, named as a verb or noun the model will guess (`read_file`, `pcap`, `decode`).
   If bash plus a playbook command does it well, do not add a tool.
2. Arguments are one JSON object with few, typed, mostly optional params and good defaults.
   Use `enum` for modes. The base class already coerces "5" -> 5, "true" -> True, a string ->
   [string], and lists the valid names on unknown arguments.
3. Pick the risk class: `read` (never asks), `write` (files; auto inside the workdir in auto
   modes), `exec` (runs programs), `network` (other hosts; scope-checked). Add `describe=` so
   the confirmation shows what will happen.
4. Bound the output. Use `truncate(clean(text), limit)` from `biss_harness.sanitize`; for big
   results write the full text to `ctx.artifact_path("name")` and return head + tail + that path,
   so the model can read_file it with offset/limit.
5. Errors: raise `ToolError("...")` for expected failures, with the fix in the message:
   "path is a directory; use list_files". Unexpected exceptions are caught by `Tool.run`.
6. Return `ToolResult(text, summary="12 matches")`; `images=[data_url]` for vision.
7. Register: add it to the tool list in the profile; test it with a direct call before an eval.

## Template
```python
from biss_harness.tools.base import ToolContext, ToolError, ToolResult, tool
from biss_harness.sanitize import clean, truncate

@tool(
    "count_lines",
    "Count lines matching a regex in a file. Use for quick log statistics.",
    params={"path": {"type": "string"}, "pattern": {"type": "string", "description": "Python regex"}},
    required=["path", "pattern"],
    risk="read",
)
def count_lines(ctx: ToolContext, path: str, pattern: str) -> ToolResult:
    p = ctx.resolve(path)
    if not p.is_file():
        raise ToolError(f"{p} is not a file; use list_files to find it")
    ...
    return ToolResult(f"{n} matching lines", summary=f"{n} lines")
```
Quick check: `uv run python -c "from mypkg.tools import count_lines as t; print(t.schema())"`.

## Write-back tools
- Structured state beats free text: e.g. `record(kind="fact", text, confidence="observed"|"inferred")`.
- Gate strong claims: a finding needs proof that was reproduced (command + output), otherwise
  store it as a hypothesis. Keep state in `ctx.agent.state`, saved with the session.

## Don't
| Don't | Instead |
|---|---|
| One tool with a `mode` that does ten jobs | Split by job, or use a small enum |
| Return unbounded output | head + tail + pointer to the full file |
| Silent failures or empty strings | ToolError with the alternative tool or argument |
| Nested or positional argument formats | Flat JSON object, defaults for everything optional |
| Mark a host-contacting tool `read` | `network`, so scope and permission apply |

## Done when
- [ ] tool has one job, flat args, a risk class and a describe for confirmations
- [ ] output is bounded and errors name the fix
- [ ] schema prints, a direct call works, and an eval exercises it
