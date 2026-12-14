"""Session records (facts, findings, flags, IOCs) and the report built from them.

Shared by bctf and bsoc. Each harness gets its own record/report tools from the factories
below, so a model only ever sees the kinds that make sense for its job.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from pathlib import Path
from typing import Any

from .base import Tool, ToolContext, ToolResult, tool

_HEADINGS = {"flag": "Flags", "finding": "Findings", "ioc": "Indicators of compromise", "fact": "Facts / timeline"}
_REPORT_FILES = {"writeup": "writeup", "incident": "incident-report", "hunt": "hunt-report"}
_REPORT_TITLES = {"writeup": "CTF writeup", "incident": "Incident report", "hunt": "Threat hunt report"}


def add_record(ctx: ToolContext, item: dict[str, Any]) -> dict[str, Any]:
    """Append a record unless the same kind+title+evidence exists; returns the stored record."""
    records = ctx.agent.state.setdefault("records", [])
    for r in records:
        if r["kind"] == item["kind"] and r["title"] == item["title"] and r.get("evidence") == item.get("evidence"):
            return r
    item["id"] = len(records) + 1
    item["ts"] = dt.datetime.now().isoformat(timespec="seconds")
    records.append(item)
    with (ctx.session_dir / "records.jsonl").open("a") as fh:
        fh.write(json.dumps(item, ensure_ascii=False) + "\n")
    return item


def make_record_tool(kinds: list[str]) -> Tool:
    @tool(
        "record",
        f"""Save a {', '.join(kinds)} to the session record (long-term memory that survives
compaction, and the source for report). Record as soon as you learn something; only new info.
confidence: observed (you saw it) or inferred (deduced, needs confirmation).
A finding needs reproducible evidence (query/command + output excerpt). list=true shows all records.""",
        params={
            "kind": {"type": "string", "enum": kinds},
            "title": {"type": "string", "description": "One line" + ("; for flag the flag itself" if "flag" in kinds else "")
                      + "; for ioc the indicator itself"},
            "evidence": {"type": "string", "description": "Exact proof: query or command + output excerpt, file:line, event id"},
            "confidence": {"type": "string", "enum": ["observed", "inferred"]},
            "severity": {"type": "string", "enum": ["info", "low", "medium", "high", "critical"]},
            "path": {"type": "string", "description": "Related artefact path (its sha256 is stored)"},
            "list": {"type": "boolean"},
        },
    )
    def record(ctx: ToolContext, kind: str = "fact", title: str = "", evidence: str = "", confidence: str = "observed",
               severity: str = "", path: str = "", list: bool = False) -> ToolResult:
        if list or not title:
            recs = ctx.agent.state.get("records", [])
            if not recs:
                return ToolResult("no records yet")
            return ToolResult("\n".join(f"#{r['id']} [{r['kind']}/{r.get('confidence', '')}{'/' + r['severity'] if r.get('severity') else ''}] "
                                        f"{r['title']} :: {r.get('evidence', '')[:160]}" for r in recs))
        item: dict[str, Any] = {"kind": kind, "title": title.strip(), "evidence": evidence.strip(), "confidence": confidence}
        if severity:
            item["severity"] = severity
        if path:
            item["path"] = str(ctx.resolve(path))
            p = Path(item["path"])
            if p.is_file() and p.stat().st_size < 500_000_000:
                item["sha256"] = hashlib.sha256(p.read_bytes()).hexdigest()
        saved = add_record(ctx, item)
        ctx.agent.ui.info(f"recorded #{saved['id']} {kind}: {title[:80]}")
        return ToolResult(f"recorded #{saved['id']}", summary=f"#{saved['id']} {kind}")

    return record


def make_report_tool(kinds: list[str]) -> Tool:
    @tool(
        "report",
        f"""Build a markdown report ({' / '.join(kinds)}) from the session records. Writes it to
the working directory and returns it so you can refine it with edit_file.""",
        params={
            "kind": {"type": "string", "enum": kinds},
            "title": {"type": "string"},
            "summary": {"type": "string", "description": "2-5 sentence summary written by you"},
        },
        required=["kind"],
        risk="write",
        describe=lambda a: f"write {a.get('kind')} report",
    )
    def report(ctx: ToolContext, kind: str, title: str = "", summary: str = "") -> ToolResult:
        recs = ctx.agent.state.get("records", [])
        title = title or _REPORT_TITLES.get(kind, "Report")
        lines = [f"# {title}", "", f"_Generated {dt.date.today().isoformat()}_", ""]
        if summary:
            lines += ["## Summary", "", summary.strip(), ""]
        for kind_key, heading in _HEADINGS.items():
            items = [r for r in recs if r["kind"] == kind_key]
            if not items:
                continue
            lines += [f"## {heading}", ""]
            if kind_key == "ioc":
                lines += ["| Indicator | Context | Confidence |", "|---|---|---|"]
                lines += [f"| `{r['title']}` | {r.get('evidence', '').replace('|', '/')[:200]} | {r.get('confidence', '')} |" for r in items]
            else:
                for r in items:
                    sev = f" **{r['severity']}**" if r.get("severity") else ""
                    lines.append(f"- {r['title']}{sev} ({r.get('confidence', '')}, {r.get('ts', '')})")
                    if r.get("evidence"):
                        lines.append(f"  - evidence: `{r['evidence'][:500]}`")
                    if r.get("path"):
                        lines.append(f"  - artefact: `{r['path']}` sha256 `{r.get('sha256', '?')}`")
            lines.append("")
        if kind == "incident":
            lines += ["## Recommendations", "", "- (fill in containment, eradication and recovery steps)", ""]
        if kind == "hunt":
            lines += ["## Queries and coverage", "", "- (list the queries run, data sources covered, and gaps)", ""]
        out = ctx.cwd / f"{_REPORT_FILES.get(kind, 'report')}-{dt.datetime.now():%Y%m%d-%H%M}.md"
        out.write_text("\n".join(lines))
        return ToolResult(f"wrote {out}\n\n" + "\n".join(lines), summary=f"wrote {out.name}")

    return report
