"""Defence / SOC tools: SIEM queries (Splunk, Elastic), log hunting on exports, Sigma, IOCs, YARA.

SIEM access is read-only by construction: the server URL and secrets come only from the
user's config or environment (never from a tool argument), Splunk searches that write,
send or run anything are refused, and on Elastic only search/read endpoints are called.
"""

from __future__ import annotations

import collections
import csv
import datetime as dt
import io
import ipaddress
import json
import os
import re
import shutil
import subprocess
import tomllib
from pathlib import Path
from typing import Any, Iterable

from ..config import CONFIG_DIR, child_env
from .base import ToolContext, ToolError, ToolResult, tool
from .ctf import ctf_python
from .records import add_record, make_record_tool, make_report_tool

# ---------------------------------------------------------------- log loading (files and SIEM exports)

_TS_PATTERNS = [
    (re.compile(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})"), "%Y-%m-%dT%H:%M:%S"),
    (re.compile(r"\[(\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2})"), "%d/%b/%Y:%H:%M:%S"),
    (re.compile(r"^(\w{3}\s+\d{1,2} \d{2}:\d{2}:\d{2})"), "%b %d %H:%M:%S"),
]
_WEB = re.compile(r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+)[^"]*" (?P<status>\d{3}) (?P<size>\S+)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?')
_AUTH_FAIL = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)")
_AUTH_OK = re.compile(r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+)")
_INVALID = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\S+)")
_TIME_KEYS = ("@timestamp", "_time", "timestamp", "TimeCreated", "time", "event.created", "UtcTime")

# Same meaning, different shapes: Windows XML/EVTX, Splunk Windows TA, winlogbeat/ECS, generic.
_ALIASES = {
    "event_id": ["EventID", "EventCode", "event_id", "winlog.event_id", "event.code", "signature_id"],
    "ip": ["IpAddress", "Source_Network_Address", "src_ip", "src", "source.ip", "winlog.event_data.IpAddress",
           "client.ip", "clientip", "ip"],
    "user": ["TargetUserName", "Account_Name", "user", "user.name", "winlog.event_data.TargetUserName",
             "TargetUser", "username"],
    "outcome": ["event.outcome", "outcome", "action"],
    "text": ["_raw", "message", "Message", "event.original", "log"],
}


def _parse_ts(line: str) -> dt.datetime | None:
    for rx, fmt in _TS_PATTERNS:
        m = rx.search(line)
        if m:
            raw = m.group(1).replace(" ", "T", 1) if "%Y-%m-%dT" in fmt else re.sub(r"\s+", " ", m.group(1))
            try:
                t = dt.datetime.strptime(raw, fmt)
                return t.replace(year=dt.date.today().year) if "%Y" not in fmt else t
            except ValueError:
                continue
    return None


def _get(row: Any, key: str) -> str:
    """Field value by name: literal key ('winlog.event_id' as a flat key) first, then a dotted path."""
    if not isinstance(row, dict):
        return ""
    val: Any = row.get(key)
    if val is None:
        cur: Any = row
        for part in key.split("."):
            cur = cur.get(part) if isinstance(cur, dict) else None
            if cur is None:
                break
        val = cur
    if val is None:
        lower = key.lower()
        val = next((v for k, v in row.items() if k.lower() == lower), None)
    if isinstance(val, list):  # Splunk multivalue (e.g. Account_Name = [subject, target]): the last is the target
        val = val[-1] if val else None
    if isinstance(val, dict):  # an object (ECS `user`, `log`): ask for a leaf like user.name
        return ""
    return "" if val is None else str(val)


def _alias(row: Any, name: str) -> str:
    for key in _ALIASES[name]:
        v = _get(row, key)
        if v:
            return v
    return ""


def _row_time(row: Any, line: str) -> dt.datetime | None:
    if isinstance(row, dict):
        for k in _TIME_KEYS:
            v = _get(row, k)
            if v:
                t = _parse_ts(v)
                if t:
                    return t
    return _parse_ts(line)


def _unwrap(rows: Iterable[Any]) -> list[Any]:
    """Splunk export lines ({"preview":..,"result":{..}}), Elastic hits ({"_source":{..}}) -> plain events."""
    out = []
    for r in rows:
        if isinstance(r, dict):
            if isinstance(r.get("result"), dict) and ("preview" in r or "offset" in r or "lastrow" in r):
                r = r["result"]
            elif isinstance(r.get("_source"), dict):
                r = {**r["_source"], **({"_index": r["_index"]} if "_index" in r else {})}
            elif "messages" in r and len(r) <= 2:
                continue
        out.append(r)
    return out


def _evtx_to_jsonl(ctx: ToolContext, p: Path) -> Path:
    out = ctx.session_dir / f"{p.stem}.evtx.jsonl"
    if out.exists():
        return out
    code = ("import sys,json\nfrom Evtx.Evtx import Evtx\nimport xml.etree.ElementTree as ET\n"
            "ns='{http://schemas.microsoft.com/win/2004/08/events/event}'\n"
            "with Evtx(sys.argv[1]) as log, open(sys.argv[2],'w') as fh:\n"
            " for r in log.records():\n  e=ET.fromstring(r.xml());s=e.find(ns+'System');d={}\n"
            "  d['EventID']=s.findtext(ns+'EventID');d['TimeCreated']=s.find(ns+'TimeCreated').get('SystemTime')\n"
            "  d['Computer']=s.findtext(ns+'Computer');d['Channel']=s.findtext(ns+'Channel')\n"
            "  for x in e.iter(ns+'Data'):\n   d[x.get('Name') or 'Data']=x.text\n  fh.write(json.dumps(d)+'\\n')\n")
    r = subprocess.run([ctf_python(), "-c", code, str(p), str(out)], capture_output=True, text=True, timeout=600,
                       env=child_env())
    if r.returncode != 0:
        raise ToolError(f"EVTX conversion failed (needs python-evtx in the tools venv; run bsoc --setup): {r.stderr[-300:]}")
    return out


def load_events(ctx: ToolContext, p: Path) -> tuple[str, list[Any]]:
    """Return (format, rows). Formats: json (dict rows), csv (dict rows), web (dict rows), text (str rows)."""
    if p.suffix.lower() == ".evtx" or p.read_bytes()[:7] == b"ElfFile":
        p = _evtx_to_jsonl(ctx, p)
    text = p.read_text(errors="replace")
    lines = text.splitlines()
    first = next((l for l in lines if l.strip()), "").lstrip()
    stripped = text.strip()
    if first.startswith(("[", "{")):
        try:  # a whole-file JSON array or object (an Elastic _search response, compact or pretty);
            data = json.loads(stripped)  # NDJSON fails here with "Extra data" and is read line by line below
            if isinstance(data, dict) and isinstance(data.get("hits"), dict):
                data = data["hits"].get("hits", [])
            elif isinstance(data, dict) and isinstance(data.get("results"), list):
                data = data["results"]
            if isinstance(data, dict):
                data = [data]
            if isinstance(data, list):
                return "json", _unwrap(data)
        except ValueError:
            pass
    if first.startswith("{"):
        rows = []
        for l in lines:
            try:
                rows.append(json.loads(l))
            except ValueError:
                continue
        return "json", _unwrap(rows)
    if _WEB.match(first):
        return "web", [m.groupdict() | {"_line": l} for l in lines if (m := _WEB.match(l))]
    if p.suffix.lower() == ".csv" or (first.count(",") >= 3 and not _parse_ts(first)):
        return "csv", list(csv.DictReader(io.StringIO(text)))
    return "text", lines


def _line_of(fmt: str):
    if fmt in ("json", "csv"):
        return lambda r: json.dumps(r, ensure_ascii=False, default=str)
    if fmt == "web":
        return lambda r: r["_line"]
    return lambda r: r


def _auth_events(rows: list[Any], fmt: str, line_of) -> tuple[list[tuple], list[tuple]]:
    """(fails, successes) as (ip, user, time, how) from sshd text, Windows 4625/4624 or ECS auth events."""
    fails, oks = [], []
    for r in rows:
        line = line_of(r)
        if fmt in ("json", "csv") and isinstance(r, dict):
            eid = _alias(r, "event_id")
            outcome = _alias(r, "outcome").lower()
            cat = (_get(r, "event.category") + " " + _get(r, "event.action")).lower()
            ip, user = _alias(r, "ip"), _alias(r, "user")
            if eid == "4625" or (outcome in ("failure", "failed") and ("auth" in cat or "logon" in cat)):
                fails.append((ip, user, _row_time(r, line), f"event {eid or outcome}"))
                continue
            if eid == "4624" or (outcome == "success" and ("auth" in cat or "logon" in cat)):
                logon_type = _get(r, "LogonType") or _get(r, "Logon_Type") or _get(r, "winlog.event_data.LogonType")
                oks.append((ip, user, _row_time(r, line), f"event {eid or outcome}" + (f" type {logon_type}" if logon_type else "")))
                continue
            line = _alias(r, "text") or ""
            if not line:
                continue
        if m := (_AUTH_FAIL.search(line) or _INVALID.search(line)):
            fails.append((m.group("ip"), m.group("user"), _row_time(r, line), "sshd"))
        elif m := _AUTH_OK.search(line):
            oks.append((m.group("ip"), m.group("user"), _row_time(r, line), f"sshd {m.group('method')}"))
    return fails, oks


@tool(
    "logs",
    """Hunt in exported logs: auth/syslog, web access logs, JSON/JSONL (Splunk JSON exports,
Elastic _search/NDJSON exports with _source, winlogbeat/ECS, EVTX auto-converted), CSV (Splunk
CSV exports). Actions: summary (format, records, time range, fields, sample), top (most common
values of field; JSON keys may be dotted, e.g. source.ip, winlog.event_id), search (regex,
optionally within field), failed_logins (brute force, password spraying and success after
failure; understands sshd, Windows 4625/4624 and ECS auth events), timeline (events per hour,
or the full history of one value with pattern=<ip/user/host>).""",
    params={
        "path": {"type": "string"},
        "action": {"type": "string", "enum": ["summary", "top", "search", "failed_logins", "timeline"]},
        "field": {"type": "string"},
        "pattern": {"type": "string"},
        "limit": {"type": "integer", "description": "Max rows (default 40)"},
    },
    required=["path", "action"],
)
def logs(ctx: ToolContext, path: str, action: str, field: str = "", pattern: str = "", limit: int = 40) -> ToolResult:
    p = ctx.resolve(path)
    if not p.is_file():
        raise ToolError(f"{p} does not exist")
    fmt, rows = load_events(ctx, p)
    limit = max(1, min(int(limit or 40), 500))
    line_of = _line_of(fmt)

    if action == "summary":
        out = [f"format: {fmt}, records: {len(rows)}"]
        step = max(1, len(rows) // 2000)
        stamps = [t for r in rows[::step] if (t := _row_time(r, line_of(r)))]
        if stamps:
            out.append(f"time range: {min(stamps)} .. {max(stamps)}")
        if fmt in ("json", "csv") and rows:
            keys: collections.Counter = collections.Counter()
            for r in rows[:500]:
                if isinstance(r, dict):
                    keys.update(_flat_keys(r))
            out.append("fields: " + ", ".join(k for k, _ in keys.most_common(60)))
        if fmt == "web":
            out.append("status: " + ", ".join(f"{k}={v}" for k, v in collections.Counter(r["status"] for r in rows).most_common(8)))
            out.append("top ips: " + ", ".join(f"{k}={v}" for k, v in collections.Counter(r["ip"] for r in rows).most_common(8)))
        if fmt == "text":
            progs = collections.Counter(m.group(1) for l in rows if (m := re.search(r"\s([\w\-./]+)(?:\[\d+\])?:\s", l)))
            out.append("programs: " + ", ".join(f"{k}={v}" for k, v in progs.most_common(12)))
        out.append("sample:\n" + "\n".join(line_of(r)[:300] for r in rows[:5]))
        return ToolResult("\n".join(out), summary=f"{fmt}, {len(rows)} records")

    if action == "top":
        if not field:
            raise ToolError("top needs field= (web: ip,user,method,path,status,ua,ref; json/csv: key name, dotted ok; text: ip|user|program)")
        if fmt in ("json", "csv", "web"):
            values = [_get(r, field) for r in rows]
        else:
            rx = {"ip": r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "user": r"(?:user|for) (\S+)", "program": r"\s([\w\-./]+)(?:\[\d+\])?:\s"}.get(field, field)
            values = [m.group(m.lastindex or 0) for l in rows for m in [re.search(rx, l)] if m]
        counts = collections.Counter(v for v in values if v)
        if not counts and fmt in ("json", "csv"):
            raise ToolError(f"no values for field {field!r}; run summary to see the field names")
        return ToolResult(f"top {field} ({len(counts)} distinct):\n" + "\n".join(f"{c:7} {v[:200]}" for v, c in counts.most_common(limit)))

    if action == "search":
        if not pattern:
            raise ToolError("search needs pattern=<regex>")
        rx = re.compile(pattern, re.I)
        hits = [r for r in rows if rx.search(_get(r, field) if field and fmt != "text" else line_of(r))]
        text = "\n".join(line_of(r)[:500] for r in hits[:limit])
        return ToolResult(f"{len(hits)} matches (showing {min(limit, len(hits))}):\n{text}", summary=f"{len(hits)} matches")

    if action == "failed_logins":
        fails, oks = _auth_events(rows, fmt, line_of)
        by_ip = collections.Counter(f[0] for f in fails if f[0])
        by_user = collections.Counter(f[1] for f in fails if f[1])
        users_per_ip = collections.defaultdict(set)
        for ip, user, *_ in fails:
            users_per_ip[ip].add(user)
        out = [f"failed attempts: {len(fails)} from {len(by_ip)} sources; successful logins: {len(oks)}",
               "by source (fails, distinct users):\n" + "\n".join(f"{c:7} {ip}  ({len(users_per_ip[ip])} users)" for ip, c in by_ip.most_common(limit)),
               "by user:\n" + "\n".join(f"{c:7} {u}" for u, c in by_user.most_common(20))]
        sus = [f"{ip} -> {user} ({how}) at {t or '?'} after {by_ip[ip]} failures from that source"
               for ip, user, t, how in oks if ip and ip in by_ip]
        if sus:
            out.append("!! successful logins from sources that also failed (possible brute-force success):\n" + "\n".join(dict.fromkeys(sus[:80])))
        spray = [ip for ip, users in users_per_ip.items() if len(users) >= 5]
        if spray:
            out.append("possible password spraying (one source, 5+ users): " + ", ".join(spray[:20]))
        if not fails and not oks:
            out.append("no authentication events recognised; use search/top with the real field names (see summary)")
        return ToolResult("\n".join(out), summary=f"{len(fails)} failures, {len(sus)} suspicious successes")

    # timeline
    if pattern:
        rx = re.compile(re.escape(pattern) if not any(ch in pattern for ch in "[]()|*+?\\") else pattern)
        hits = [r for r in rows if rx.search(line_of(r))]
        hits.sort(key=lambda r: _row_time(r, line_of(r)) or dt.datetime.min)
        return ToolResult(f"{len(hits)} events for {pattern} (time ordered):\n" + "\n".join(line_of(h)[:400] for h in hits[: limit * 3]))
    buckets: collections.Counter = collections.Counter()
    for r in rows:
        t = _row_time(r, line_of(r))
        if t:
            buckets[t.strftime("%Y-%m-%d %H:00")] += 1
    peak = max(buckets.values()) if buckets else 1
    out_s = "\n".join(f"{k}  {v:6}  {'#' * max(1, v * 40 // peak)}" for k, v in sorted(buckets.items())[-200:])
    return ToolResult("events per hour:\n" + (out_s or "(no timestamps parsed)"))


def _flat_keys(d: dict, prefix: str = "") -> list[str]:
    keys = []
    for k, v in d.items():
        name = f"{prefix}{k}"
        if isinstance(v, dict) and v:
            keys += _flat_keys(v, name + ".")
        else:
            keys.append(name)
    return keys


# ---------------------------------------------------------------- SIEM connections


class Backend:
    def __init__(self, kind: str, url: str, auth: tuple[str, str] | None, header: str | None, verify: bool | str):
        self.kind, self.url, self.auth, self.header, self.verify = kind, url.rstrip("/"), auth, header, verify

    @property
    def host(self) -> str:
        return re.sub(r"^\w+://", "", self.url).split("/")[0]

    def secrets(self) -> list[str]:
        out = [s for s in ((self.auth or ("", ""))[1], self.header or "") if s]
        if self.header and " " in self.header:
            out.append(self.header.split(" ", 1)[1])
        return out


def _env_or(name: str, section: dict, key: str) -> str:
    """BISS_<NAME> env var, else the env var named by section[key + '_env'], else section[key] (non-secret keys only)."""
    if os.environ.get(name):
        return os.environ[name]
    if section.get(f"{key}_env"):
        return os.environ.get(section[f"{key}_env"], "")
    return str(section.get(key, "")) if key in ("url", "user", "verify") else ""


def siem_backends() -> dict[str, Backend]:
    """Read ~/.config/biss-harness/soc.toml and BISS_SPLUNK_* / BISS_ELASTIC_* env vars.
    Secrets come from env vars only (directly or named in soc.toml with *_env)."""
    cfg: dict[str, Any] = {}
    path = CONFIG_DIR / "soc.toml"
    if path.is_file():
        with path.open("rb") as fh:
            cfg = tomllib.load(fh)
    found: dict[str, Backend] = {}
    for kind in ("splunk", "elastic"):
        sec = cfg.get(kind) or {}
        up = kind.upper()
        url = _env_or(f"BISS_{up}_URL", sec, "url")
        if not url:
            continue
        verify_raw = _env_or(f"BISS_{up}_VERIFY", sec, "verify") or "true"
        verify: bool | str = verify_raw if os.path.exists(verify_raw) else verify_raw.lower() not in ("0", "false", "no")
        header = None
        if kind == "splunk" and (token := _env_or("BISS_SPLUNK_TOKEN", sec, "token")):
            header = f"Bearer {token}"
        if kind == "elastic" and (key := _env_or("BISS_ELASTIC_API_KEY", sec, "api_key")):
            header = f"ApiKey {key}"
        user = _env_or(f"BISS_{up}_USER", sec, "user")
        password = _env_or(f"BISS_{up}_PASSWORD", sec, "password")
        found[kind] = Backend(kind, url, (user, password) if user and password and not header else None, header, verify)
    return found


def _scrub(text: str, backend: Backend) -> str:
    for s in backend.secrets():
        if len(s) >= 6:
            text = text.replace(s, "[secret]")
    return text


def _client(b: Backend, timeout: float = 180.0):
    import httpx
    headers = {"Authorization": b.header} if b.header else {}
    return httpx.Client(base_url=b.url, headers=headers, auth=b.auth, verify=b.verify, timeout=timeout)


def _http_error(b: Backend, resp) -> ToolError:
    body = resp.text[:800]
    return ToolError(_scrub(f"{b.kind} HTTP {resp.status_code}: {body}", b))


# Splunk commands that write, alert, run code, call out or read server config/secrets.
_SPL_DENY = re.compile(
    r"(?i)(?:^|\||\[)\s*(delete|collect|mcollect|meventcollect|tscollect|outputlookup|outputcsv|outputtext|"
    r"sendemail|sendalert|sendresults|script|run|runshellscript|dbxoutput|dbxquery|rest|map|dump|outputtelemetry|"
    r"summaryindex|sumindex|stash|savedsearch|loadjob|sendtophantom|sendtosoar)\b")
_INDEX_OK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.*,\-:]*$")


def _spl(query: str) -> str:
    q = query.strip()
    if m := _SPL_DENY.search(q):
        raise ToolError(f"refused: the SPL command '{m.group(1)}' can change data, send data or run code; "
                        "this harness only searches. Ask the user to run it themselves if needed.")
    if not q.startswith("|") and not q.lower().startswith("search "):
        q = "search " + q
    return q


def _splunk_export(b: Backend, search: str, earliest: str, latest: str, limit: int) -> tuple[list[dict], list[str]]:
    data = {"search": f"{search} | head {limit + 1}", "output_mode": "json"}
    if earliest:
        data["earliest_time"] = earliest
    if latest:
        data["latest_time"] = latest
    final, preview, msgs = [], [], []
    with _client(b) as c:
        for path in ("/services/search/v2/jobs/export", "/services/search/jobs/export"):
            with c.stream("POST", path, data=data) as resp:
                if resp.status_code == 404 and "v2" in path:
                    continue  # Splunk < 9.0.2 has only the v1 endpoint
                if resp.status_code >= 400:
                    resp.read()
                    raise _http_error(b, resp)
                for line in resp.iter_lines():
                    if not line.strip():
                        continue
                    try:
                        obj = json.loads(line)
                    except ValueError:
                        continue
                    for m in obj.get("messages") or []:
                        msgs.append(f"{m.get('type')}: {m.get('text')}")
                    if isinstance(obj.get("result"), dict):
                        if obj.get("preview"):
                            if obj.get("offset", 0) == 0:
                                preview = []
                            preview.append(obj["result"])
                        else:
                            final.append(obj["result"])
            break
    return (final or preview), msgs


def _esql(b: Backend, query: str, earliest: str, latest: str, limit: int) -> list[dict]:
    q = query.strip()
    if not re.search(r"(?i)\|\s*LIMIT\s+\d+", q):
        q += f"\n| LIMIT {limit + 1}"
    body: dict[str, Any] = {"query": q}
    if earliest or latest:
        rng = {k: v for k, v in (("gte", earliest), ("lte", latest)) if v}
        body["filter"] = {"range": {"@timestamp": rng}}
    with _client(b) as c:
        resp = c.post("/_query", params={"format": "json"}, json=body)
    if resp.status_code >= 400:
        raise _http_error(b, resp)
    data = resp.json()
    cols = [col["name"] for col in data.get("columns", [])]
    return [dict(zip(cols, row, strict=False)) for row in data.get("values", [])]


def _lucene(b: Backend, index: str, query: str, earliest: str, latest: str, limit: int) -> tuple[list[dict], int]:
    if not index or not _INDEX_OK.match(index):
        raise ToolError("language=lucene needs index= (a name or pattern such as logs-*; no leading _ or .)")
    must = [{"query_string": {"query": query or "*"}}]
    filt = []
    if earliest or latest:
        filt.append({"range": {"@timestamp": {k: v for k, v in (("gte", earliest), ("lte", latest)) if v}}})
    body = {"size": limit + 1, "query": {"bool": {"must": must, "filter": filt}}, "track_total_hits": True,
            "sort": [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}]}
    with _client(b) as c:
        resp = c.post(f"/{index}/_search", json=body)
    if resp.status_code >= 400:
        raise _http_error(b, resp)
    data = resp.json()
    hits = data.get("hits", {})
    total = hits.get("total", {}).get("value", 0) if isinstance(hits.get("total"), dict) else hits.get("total", 0)
    return _unwrap(hits.get("hits", [])), total


def _table(rows: list[dict], limit: int) -> str:
    if not rows:
        return "(no results)"
    keys: list[str] = []
    for r in rows[:limit]:
        for k in r:
            if k not in keys and not (k.startswith("_") and k not in ("_time", "_raw", "_index")):
                keys.append(k)
    if "_raw" in rows[0]:
        keys = [k for k in ("_time", "host", "source", "sourcetype") if k in keys] + ["_raw"]
    keys = keys[:14]

    def cell(v: Any) -> str:
        s = json.dumps(v, ensure_ascii=False, default=str) if isinstance(v, (dict, list)) else str("" if v is None else v)
        return s.replace("\n", " ").replace("|", "/")[:160 if len(keys) <= 3 else 70]
    lines = [" | ".join(keys)]
    lines += [" | ".join(cell(r.get(k)) for k in keys) for r in rows[:limit]]
    return "\n".join(lines)


def _pick(backends: dict[str, Backend], name: str) -> Backend:
    if not backends:
        raise ToolError("no SIEM configured. The user sets BISS_SPLUNK_URL + BISS_SPLUNK_TOKEN or BISS_ELASTIC_URL + "
                        "BISS_ELASTIC_API_KEY (or ~/.config/biss-harness/soc.toml); meanwhile work on exported files with logs.")
    if name:
        if name not in backends:
            raise ToolError(f"{name} is not configured; configured: {', '.join(backends)}")
        return backends[name]
    if len(backends) > 1:
        raise ToolError(f"several SIEMs configured ({', '.join(backends)}): pass backend=")
    return next(iter(backends.values()))


@tool(
    "siem",
    """Query the user's SIEM, read-only (Splunk or Elastic, configured by the user). Actions:
status (configured backends and a connection test), indexes (indexes / data streams with
event counts), fields (field names of an index, with types or sample values), search (run a
query). Splunk: SPL, e.g. 'index=wineventlog EventCode=4625 | stats count by src_ip'; use
earliest/latest (Splunk time like -24h, -7d@d or ISO). Elastic: ES|QL by default, e.g.
'FROM logs-* | WHERE event.code == "4625" | STATS c = COUNT(*) BY source.ip | SORT c DESC',
or language=lucene with index= and a query_string. Results are capped at limit; all returned
rows are saved as JSONL so you can continue offline with logs(path=...).""",
    params={
        "action": {"type": "string", "enum": ["status", "indexes", "fields", "search"]},
        "query": {"type": "string", "description": "SPL, ES|QL or Lucene query string"},
        "backend": {"type": "string", "enum": ["splunk", "elastic"], "description": "Only needed when both are configured"},
        "index": {"type": "string", "description": "Index/pattern for fields, and for lucene searches"},
        "language": {"type": "string", "enum": ["spl", "esql", "lucene"]},
        "earliest": {"type": "string", "description": "Start of the time range (Splunk default -24h; Elastic: none unless set, e.g. now-7d)"},
        "latest": {"type": "string"},
        "limit": {"type": "integer", "description": "Rows to return (default 50, max 1000)"},
    },
    required=["action"],
    describe=lambda a: f"siem {a.get('action')} {a.get('backend') or ''} {a.get('query', '')[:200]}",
)
def siem(ctx: ToolContext, action: str, query: str = "", backend: str = "", index: str = "", language: str = "",
         earliest: str = "", latest: str = "", limit: int = 50) -> ToolResult:
    import httpx
    backends = siem_backends()
    if action == "status":
        if not backends:
            return ToolResult("no SIEM configured (BISS_SPLUNK_URL/BISS_SPLUNK_TOKEN or BISS_ELASTIC_URL/BISS_ELASTIC_API_KEY, "
                              "or ~/.config/biss-harness/soc.toml). Work on exported files with logs.")
        lines = []
        for b in backends.values():
            try:
                with _client(b, timeout=15) as c:
                    resp = c.get("/services/server/info", params={"output_mode": "json"}) if b.kind == "splunk" else c.get("/")
                if resp.status_code < 400:
                    info = resp.json()
                    ver = (info.get("entry") or [{}])[0].get("content", {}).get("version") if b.kind == "splunk" else \
                        info.get("version", {}).get("number")
                    lines.append(f"{b.kind}: {b.host} reachable, version {ver or '?'}")
                else:
                    lines.append(f"{b.kind}: {b.host} HTTP {resp.status_code} ({'check the token' if resp.status_code in (401, 403) else resp.text[:120]})")
            except (httpx.HTTPError, ValueError) as exc:
                lines.append(f"{b.kind}: {b.host} not reachable ({type(exc).__name__}: {str(exc)[:120]})")
        text = "\n".join(lines)
        for each in backends.values():
            text = _scrub(text, each)
        return ToolResult(text)

    b = _pick(backends, backend)
    limit = max(1, min(int(limit or 50), 1000))
    try:
        if action == "indexes":
            with _client(b) as c:
                if b.kind == "splunk":
                    resp = c.get("/services/data/indexes", params={"output_mode": "json", "count": 0})
                    if resp.status_code >= 400:
                        raise _http_error(b, resp)
                    rows = [{"index": e["name"], "events": e.get("content", {}).get("totalEventCount"),
                             "earliest": e.get("content", {}).get("minTime"), "latest": e.get("content", {}).get("maxTime")}
                            for e in resp.json().get("entry", []) if not e["name"].startswith("_")]
                else:
                    resp = c.get("/_cat/indices", params={"format": "json", "h": "index,docs.count", "expand_wildcards": "all"})
                    if resp.status_code >= 400:
                        raise _http_error(b, resp)
                    counts = {r["index"]: int(r.get("docs.count") or 0) for r in resp.json()}
                    res = c.get("/_resolve/index/*", params={"expand_wildcards": "open"})
                    streams = res.json().get("data_streams", []) if res.status_code < 400 else []
                    backing = {i for s in streams for i in s.get("backing_indices", [])}
                    rows = [{"index": s["name"], "type": "data stream",
                             "events": sum(counts.get(i, 0) for i in s.get("backing_indices", []))} for s in streams]
                    rows += [{"index": i, "type": "index", "events": n} for i, n in sorted(counts.items())
                             if i not in backing and not i.startswith(".")]
            return ToolResult(_table(rows, 300), summary=f"{len(rows)} indexes")

        if action == "fields":
            if not index or not _INDEX_OK.match(index):
                raise ToolError("fields needs index= (a name or pattern, e.g. wineventlog or logs-*)")
            if b.kind == "splunk":
                spl = _spl(f"search index={index} | head 2000 | fieldsummary maxvals=3 | table field count distinct_count values")
                rows, msgs = _splunk_export(b, spl, earliest or "-24h", latest, 400)
                text = _table(rows, 400) + ("\n" + "\n".join(msgs) if msgs else "")
                return ToolResult(_scrub(text, b), summary=f"{len(rows)} fields")
            with _client(b) as c:
                resp = c.get(f"/{index}/_mapping")
            if resp.status_code >= 400:
                raise _http_error(b, resp)
            fields: dict[str, str] = {}

            def walk(props: dict, prefix: str = "") -> None:
                for name, spec in props.items():
                    full = prefix + name
                    if "properties" in spec:
                        walk(spec["properties"], full + ".")
                    else:
                        fields.setdefault(full, spec.get("type", "object"))
            for m in resp.json().values():
                walk(m.get("mappings", {}).get("properties", {}))
            text = "\n".join(f"{k}  {v}" for k, v in sorted(fields.items())[:600])
            return ToolResult(f"{len(fields)} fields in {index}:\n{text}", summary=f"{len(fields)} fields")

        # search
        if not query.strip():
            raise ToolError("search needs query=")
        lang = language or ("spl" if b.kind == "splunk" else "esql")
        msgs: list[str] = []
        total = None
        if b.kind == "splunk":
            if lang != "spl":
                raise ToolError("Splunk takes SPL (language=spl)")
            rows, msgs = _splunk_export(b, _spl(query), earliest or "-24h", latest, limit)
            span = f"time range {earliest or '-24h'} .. {latest or 'now'}"
        elif lang == "esql":
            rows = _esql(b, query, earliest, latest, limit)
            span = f"time filter {earliest or '-'} .. {latest or '-'}"
        elif lang == "lucene":
            rows, total = _lucene(b, index, query, earliest, latest, limit)
            span = f"index {index}, time filter {earliest or '-'} .. {latest or '-'}"
        else:
            raise ToolError("Elastic takes language=esql or lucene")
    except httpx.HTTPError as exc:
        raise ToolError(_scrub(f"{b.kind} at {b.host}: {type(exc).__name__}: {exc}", b)) from None

    more = len(rows) > limit
    rows = rows[:limit]
    saved = ctx.artifact_path(f"siem-{b.kind}", ".jsonl")
    saved.write_text("".join(json.dumps(r, ensure_ascii=False, default=str) + "\n" for r in rows))
    head = f"{b.kind} {lang}: {len(rows)} rows{' (more exist; narrow the query or raise limit)' if more else ''}"
    if total is not None:
        head += f", {total} total hits"
    head += f"; {span}; saved {saved}"
    if not rows and b.kind == "splunk":
        head += "\nno results: check the index name (action=indexes), field names (action=fields) and widen earliest"
    text = head + ("\n" + "\n".join(msgs) if msgs else "") + "\n" + _table(rows, limit)
    return ToolResult(_scrub(text, b), summary=f"{len(rows)} rows")


# ---------------------------------------------------------------- Sigma (check, test locally, convert)

_SIGMA_MODS = {"contains", "startswith", "endswith", "all", "re", "cased", "exists", "gt", "gte", "lt", "lte",
               "windash", "base64", "base64offset", "cidr", "i", "m", "s"}
_SIGMA_LEVELS = {"informational", "low", "medium", "high", "critical"}


def _load_yaml(text: str) -> Any:
    try:
        import yaml
    except ImportError as exc:
        raise ToolError("pyyaml is not installed (uv sync)") from exc
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ToolError(f"YAML error: {exc}") from None


def _tokens(cond: str) -> list[str]:
    return re.findall(r"\(|\)|[^\s()]+", cond)


class _Cond:
    """Recursive-descent parser for Sigma conditions -> nested tuples."""

    def __init__(self, cond: str, names: list[str]):
        self.t, self.i, self.names = _tokens(cond), 0, names

    def peek(self) -> str | None:
        return self.t[self.i].lower() if self.i < len(self.t) else None

    def take(self) -> str:
        self.i += 1
        return self.t[self.i - 1]

    def parse(self):
        node = self.or_()
        if self.peek() is not None:
            if self.peek() == "|":
                raise ToolError("aggregations in the condition ('| count() ...') are not supported; use a correlation rule or a SIEM query")
            raise ToolError(f"unexpected token in condition: {self.t[self.i]!r}")
        return node

    def or_(self):
        node = self.and_()
        while self.peek() == "or":
            self.take()
            node = ("or", node, self.and_())
        return node

    def and_(self):
        node = self.not_()
        while self.peek() == "and":
            self.take()
            node = ("and", node, self.not_())
        return node

    def not_(self):
        if self.peek() == "not":
            self.take()
            return ("not", self.not_())
        return self.atom()

    def atom(self):
        tok = self.peek()
        if tok is None:
            raise ToolError("condition ends early")
        if tok == "(":
            self.take()
            node = self.or_()
            if self.peek() != ")":
                raise ToolError("missing ) in condition")
            self.take()
            return node
        if tok in ("1", "all", "any") and self.i + 1 < len(self.t) and self.t[self.i + 1].lower() == "of":
            quant = self.take().lower()
            self.take()
            target = self.take()
            pool = [n for n in self.names if not n.startswith("_")] if target.lower() == "them" else \
                [n for n in self.names if re.fullmatch(re.escape(target).replace(r"\*", ".*"), n)]
            if not pool:
                raise ToolError(f"'{quant} of {target}' matches no detection identifier")
            return ("all" if quant == "all" else "any", [("id", n) for n in pool])
        name = self.take()
        if name not in self.names:
            raise ToolError(f"condition names {name!r}, which is not defined under detection")
        return ("id", name)


_WINDASH = ("-", "/", "\u2013", "\u2014", "\u2015")  # -, /, en dash, em dash, horizontal bar


def _sigma_value_rx(value: Any, mods: set[str]) -> re.Pattern[str]:
    s = "" if value is None else str(value)
    if "re" in mods:
        return re.compile(s, 0 if "cased" in mods else re.I)
    out, i = "", 0
    while i < len(s):  # Sigma wildcards: * and ?, escaped with backslash
        ch = s[i]
        if ch == "\\" and i + 1 < len(s) and s[i + 1] in "*?\\":
            out += re.escape(s[i + 1])
            i += 2
            continue
        out += ".*" if ch == "*" else "." if ch == "?" else re.escape(ch)
        i += 1
    if "contains" in mods:
        out = f".*{out}.*"
    elif "startswith" in mods:
        out = f"{out}.*"
    elif "endswith" in mods:
        out = f".*{out}"
    if "windash" in mods:
        out = out.replace(r"\-", "[" + "".join(_WINDASH) + "]")
    return re.compile(f"^(?:{out})$", re.S | (0 if "cased" in mods else re.I))


def _field_match(row: Any, field: str, mods: set[str], values: Any, text: str) -> bool:
    vals = values if isinstance(values, list) else [values]
    if "exists" in mods:
        return bool(_get(row, field)) == bool(vals[0])
    actual = _get(row, field)
    if not field:
        actual = text
    hits = []
    for v in vals:
        if v is None:
            hits.append(actual == "")
        elif mods & {"gt", "gte", "lt", "lte"}:
            try:
                a, b = float(actual), float(v)
            except ValueError:
                hits.append(False)
                continue
            hits.append((a > b) if "gt" in mods else (a >= b) if "gte" in mods else (a < b) if "lt" in mods else (a <= b))
        elif "cidr" in mods:
            try:
                hits.append(ipaddress.ip_address(actual) in ipaddress.ip_network(str(v), strict=False))
            except ValueError:
                hits.append(False)
        else:
            rx = _sigma_value_rx(v, mods)  # |re is an unanchored search, like Splunk's regex command
            hits.append(bool(rx.search(actual) if "re" in mods else rx.match(actual)))
    return all(hits) if "all" in mods else any(hits)


def _split_key(key: str) -> tuple[str, set[str]]:
    field, *mods = str(key).split("|")
    return field, {m.lower() for m in mods}


def _ident_match(row: Any, spec: Any, text: str) -> bool:
    if isinstance(spec, dict):
        return all(_field_match(row, *_split_key(k), v, text) for k, v in spec.items())
    if isinstance(spec, list):
        if all(isinstance(x, dict) for x in spec):
            return any(_ident_match(row, x, text) for x in spec)
        return any(_sigma_value_rx(x, {"contains"}).match(text) for x in spec)  # keyword list
    return bool(_sigma_value_rx(spec, {"contains"}).match(text))


def _eval(node, row: Any, det: dict, text: str) -> bool:
    op = node[0]
    if op == "id":
        return _ident_match(row, det[node[1]], text)
    if op == "not":
        return not _eval(node[1], row, det, text)
    if op == "and":
        return _eval(node[1], row, det, text) and _eval(node[2], row, det, text)
    if op == "or":
        return _eval(node[1], row, det, text) or _eval(node[2], row, det, text)
    parts = [_eval(n, row, det, text) for n in node[1]]
    return all(parts) if op == "all" else any(parts)


def parse_sigma(text: str) -> tuple[dict, list, list[str], list[str]]:
    """-> (rule, condition trees, problems, warnings)."""
    rule = _load_yaml(text)
    problems, warnings = [], []
    if not isinstance(rule, dict):
        raise ToolError("a Sigma rule is a YAML mapping (title, logsource, detection ...)")
    for key in ("title", "logsource", "detection"):
        if key not in rule:
            problems.append(f"missing required key: {key}")
    for key in ("id", "description", "level", "status", "falsepositives", "tags"):
        if key not in rule:
            warnings.append(f"no {key}")
    if rule.get("level") and rule["level"] not in _SIGMA_LEVELS:
        problems.append(f"level must be one of {sorted(_SIGMA_LEVELS)}")
    ls = rule.get("logsource")
    if ls is not None and not (isinstance(ls, dict) and any(k in ls for k in ("product", "category", "service"))):
        problems.append("logsource needs product, category and/or service")
    det = rule.get("detection") or {}
    trees = []
    if not isinstance(det, dict) or "condition" not in det:
        problems.append("detection needs a condition")
        return rule, trees, problems, warnings
    names = [k for k in det if k != "condition" and k != "timeframe"]
    for name in names:
        spec = det[name]
        maps = spec if isinstance(spec, list) and all(isinstance(x, dict) for x in spec) else [spec] if isinstance(spec, dict) else []
        for m in maps:
            for key in m:
                for mod in _split_key(key)[1]:
                    if mod not in _SIGMA_MODS:
                        problems.append(f"{name}: unknown modifier |{mod} in {key!r}")
                    elif mod in ("base64", "base64offset"):
                        problems.append(f"{name}: |{mod} is valid Sigma but not supported by this tool's test/convert")
    conds = det["condition"] if isinstance(det["condition"], list) else [det["condition"]]
    for c in conds:
        try:
            trees.append(_Cond(str(c), names).parse())
        except ToolError as exc:
            problems.append(f"condition {c!r}: {exc}")
    return rule, trees, problems, warnings


def _fields_of(det: dict) -> list[str]:
    out = []
    for k, spec in det.items():
        if k == "condition":
            continue
        maps = spec if isinstance(spec, list) else [spec]
        for m in maps:
            if isinstance(m, dict):
                out += [_split_key(key)[0] for key in m]
    return list(dict.fromkeys(f for f in out if f))


def _q(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _convert(node, det: dict, target: str, fmap: dict[str, str]) -> str:
    op = node[0]
    if op in ("and", "or"):
        j = f" {op.upper()} " if target != "esql" else f" {op} "
        return f"({_convert(node[1], det, target, fmap)}{j}{_convert(node[2], det, target, fmap)})"
    if op == "not":
        return ("NOT " if target != "esql" else "NOT ") + _convert(node[1], det, target, fmap)
    if op in ("all", "any"):
        j = " AND " if op == "all" else " OR "
        return "(" + j.join(_convert(n, det, target, fmap) for n in node[1]) + ")"
    spec = det[node[1]]
    maps = spec if isinstance(spec, list) and all(isinstance(x, dict) for x in spec) else [spec] if isinstance(spec, dict) else None
    if maps is None:  # keywords
        words = spec if isinstance(spec, list) else [spec]
        if target == "esql":
            raise ToolError("keyword (field-less) detections cannot be converted to ES|QL; name the field")
        return "(" + " OR ".join(_q(str(w)) if target == "splunk" else _q(str(w)) for w in words) + ")"
    parts = []
    for m in maps:
        clauses = []
        for key, values in m.items():
            field, mods = _split_key(key)
            field = fmap.get(field, field)
            vals = values if isinstance(values, list) else [values]
            subs = [_conv_one(field, mods, v, target) for v in vals]
            clauses.append("(" + (" AND " if "all" in mods else " OR ").join(subs) + ")" if len(subs) > 1 else subs[0])
        parts.append("(" + " AND ".join(clauses) + ")")
    return parts[0] if len(parts) == 1 else "(" + " OR ".join(parts) + ")"


def _esql_str(s: str) -> str:
    """ES|QL triple-quoted literal: no string escapes, so LIKE/RLIKE see the pattern as written."""
    return f'"""{s}"""' if '"""' not in s and not s.endswith('"') else _q(s)


def _conv_one(field: str, mods: set[str], v: Any, target: str) -> str:
    if "windash" in mods and v is not None and "-" in str(v):
        rest = mods - {"windash"}
        variants = dict.fromkeys(str(v).replace("-", d) for d in _WINDASH)
        return "(" + " OR ".join(_conv_one(field, rest, x, target) for x in variants) + ")"
    if v is None:
        return {"splunk": f"NOT {field}=*", "esql": f"{field} IS NULL", "lucene": f"NOT _exists_:{field}"}[target]
    s = str(v)
    if "re" in mods:
        if target == "splunk":
            raise ToolError("|re cannot go into a plain SPL search clause; write it as | regex field=... by hand")
        if s.startswith("(?i)"):
            raise ToolError("ES|QL RLIKE and Lucene regexes have no (?i) flag; drop it and use a field that is "
                            "lowercased (or [Cc]haracter classes), then convert again")
        es = s[1:] if s.startswith("^") else ".*" + s  # ES regexes are anchored; Sigma's |re is a search
        es = es[:-1] if es.endswith("$") and not es.endswith("\\$") else es + ".*"
        return f"{field} RLIKE {_esql_str(es)}" if target == "esql" else f"{field}:/{es}/"
    if mods & {"gt", "gte", "lt", "lte", "cidr", "exists"}:
        sym = {"gt": ">", "gte": ">=", "lt": "<", "lte": "<="}
        m = next(iter(mods & set(sym))) if mods & set(sym) else None
        if m:
            return f"{field}{sym[m]}{s}" if target != "lucene" else f"{field}:{sym[m]}{s}"
        if "exists" in mods:
            return {"splunk": f"{field}=*", "esql": f"{field} IS NOT NULL", "lucene": f"_exists_:{field}"}[target]
        return {"splunk": f'| where cidrmatch("{s}", {field})', "esql": f"CIDR_MATCH({field}, {_q(s)})", "lucene": f"{field}:{_q(s)}"}[target]
    pat = s
    if "contains" in mods:
        pat = f"*{s}*"
    elif "startswith" in mods:
        pat = f"{s}*"
    elif "endswith" in mods:
        pat = f"*{s}"
    if target == "splunk":
        return f"{field}={_q(pat)}"
    if target == "esql":
        lhs, val = (field, pat) if "cased" in mods else (f"TO_LOWER({field})", pat.lower())
        if "*" in pat or "?" in pat:
            # LIKE treats backslash as its own escape character
            return f"{lhs} LIKE {_esql_str(val.replace(chr(92), chr(92) * 2))}"
        return f"{lhs} == {_q(val)}"
    esc = re.sub(r'([+\-=&|><!(){}\[\]^"~:\\/ ])', r"\\\1", pat)
    return f"{field}:{esc}"


@tool(
    "sigma",
    """Work on a Sigma detection rule (inline YAML or a .yml file). Actions: check (schema,
condition, modifiers, fields used), test (run the rule locally against a log file the logs tool
can read: JSON/JSONL, Splunk/Elastic exports, CSV, EVTX; reports matching events), convert
(to a Splunk SPL search, an ES|QL WHERE query or a Lucene query; field_map renames fields,
e.g. {"Image": "process.executable"} for ECS). Test against malicious AND benign data before
calling a rule done; then run the converted query on the SIEM with siem.""",
    params={
        "action": {"type": "string", "enum": ["check", "test", "convert"]},
        "rule": {"type": "string", "description": "Inline Sigma YAML"},
        "rule_path": {"type": "string", "description": "Path to a .yml rule"},
        "path": {"type": "string", "description": "Log file to test against"},
        "target": {"type": "string", "enum": ["splunk", "esql", "lucene"]},
        "field_map": {"type": "object", "description": "Sigma field -> SIEM field"},
        "index": {"type": "string", "description": "Index/pattern to put in the converted query"},
        "limit": {"type": "integer", "description": "Matches to show for test (default 20)"},
    },
    required=["action"],
)
def sigma(ctx: ToolContext, action: str, rule: str = "", rule_path: str = "", path: str = "", target: str = "splunk",
          field_map: dict | None = None, index: str = "", limit: int = 20) -> ToolResult:
    if rule_path:
        rp = ctx.resolve(rule_path)
        if not rp.is_file():
            raise ToolError(f"{rp} does not exist")
        rule = rp.read_text()
    if not rule.strip():
        raise ToolError("give rule (YAML text) or rule_path")
    parsed, trees, problems, warnings = parse_sigma(rule)
    det = parsed.get("detection") or {}
    if action == "check" or problems:
        out = [f"title: {parsed.get('title', '?')}", f"logsource: {parsed.get('logsource')}",
               f"fields: {', '.join(_fields_of(det)) or '(keywords only)'}"]
        out.append("problems:\n- " + "\n- ".join(problems) if problems else "valid: no problems found")
        if warnings:
            out.append("recommended keys missing: " + ", ".join(warnings))
        return ToolResult("\n".join(out), is_error=bool(problems) and action != "check",
                          summary="problems" if problems else "valid")
    if action == "test":
        if not path:
            raise ToolError("test needs path= (a log file)")
        p = ctx.resolve(path)
        if not p.is_file():
            raise ToolError(f"{p} does not exist")
        fmt, rows = load_events(ctx, p)
        line_of = _line_of(fmt)
        hits = []
        for r in rows:
            text = line_of(r)
            if any(_eval(t, r, det, text) for t in trees):
                hits.append(text)
        missing = [f for f in _fields_of(det) if fmt in ("json", "csv") and rows and not any(_get(r, f) for r in rows[:2000])]
        out = f"{len(hits)} of {len(rows)} events match"
        if missing:
            out += f"\nnote: these rule fields never appear in the data: {', '.join(missing)} (field names differ? use the real names)"
        out += "\n" + "\n".join(h[:400] for h in hits[: max(1, min(int(limit or 20), 200))])
        return ToolResult(out, summary=f"{len(hits)}/{len(rows)} match")
    if isinstance(field_map, str):
        try:
            field_map = json.loads(field_map) if field_map.strip() else {}
        except json.JSONDecodeError as exc:
            raise ToolError(f"field_map must be an object like {{\"Image\": \"process.executable\"}}: {exc}") from exc
    if not isinstance(field_map, (dict, type(None))):
        raise ToolError("field_map must be an object: Sigma field -> SIEM field")
    fmap = {str(k): str(v) for k, v in (field_map or {}).items()}
    exprs = [_convert(t, det, target, fmap) for t in trees]
    body = " OR ".join(exprs) if len(exprs) > 1 else exprs[0]
    if target == "splunk":
        q = (f"index={index} " if index else "") + body
        if "| where cidrmatch" in q:
            q += "\n(note: move the cidrmatch clause after the search, e.g. ... | where cidrmatch(...))"
    elif target == "esql":
        q = f"FROM {index or '<index-pattern>'}\n| WHERE {body}\n| LIMIT 100"
    else:
        q = body
    return ToolResult(f"{target} query (check field names against the SIEM with siem fields):\n{q}", summary=f"{target} query")


# ---------------------------------------------------------------- IOCs

_REFANG = [(re.compile(r"(?i)hxxp"), "http"), (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]"), "."),
           (re.compile(r"\[:\]"), ":"), (re.compile(r"\[@\]|\[at\]"), "@"), (re.compile(r"\[/\]"), "/")]
_IOC_RX = {
    "url": re.compile(r"\b(?:https?|ftp)://[^\s\"'<>\]\)]+", re.I),
    "email": re.compile(r"\b[\w.+-]+@(?:[a-z0-9-]+\.)+[a-z]{2,24}\b", re.I),
    "ipv4": re.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b"),
    "sha256": re.compile(r"\b[a-f0-9]{64}\b", re.I),
    "sha1": re.compile(r"\b[a-f0-9]{40}\b", re.I),
    "md5": re.compile(r"\b[a-f0-9]{32}\b", re.I),
    "cve": re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I),
    "domain": re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.I),
}
_FILE_EXT = set("exe dll sys bat cmd ps1 psm1 vbs js jse wsf hta txt log json xml yml yaml csv dat bin tmp lnk "
                "zip rar gz 7z tar png jpg jpeg gif bmp ico html htm php asp aspx jsp cfg ini conf md py sh so doc docx "
                "xls xlsx xlsm ppt pptx pdf rtf msi iso img evtx pcap pcapng db sqlite local lan internal".split())


def _defang(v: str) -> str:
    return v.replace("http", "hxxp").replace(".", "[.]").replace("@", "[@]")


def extract_iocs(text: str, include_private: bool = False) -> dict[str, list[str]]:
    for rx, rep in _REFANG:
        text = rx.sub(rep, text)
    found: dict[str, list[str]] = {}
    taken: set[str] = set()
    for kind, rx in _IOC_RX.items():
        vals = []
        for m in rx.finditer(text):
            v = m.group(0).rstrip(".,;")
            if kind in ("sha1", "md5") and any(v.lower() in t for t in taken):
                continue
            if kind == "ipv4" and not include_private:
                ip = ipaddress.ip_address(v)
                if ip.is_private or ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_reserved or ip.is_link_local:
                    continue
            if kind == "domain":
                low = v.lower()
                if low.rsplit(".", 1)[-1] in _FILE_EXT or any(low in t for t in taken):
                    continue
            vals.append(v)
        vals = list(dict.fromkeys(vals))
        if vals:
            found[kind] = vals
            taken |= {v.lower() for v in vals}
    return found


@tool(
    "ioc",
    """Extract indicators of compromise from text or a file: URLs, domains, IPv4 (public only
unless include_private), emails, MD5/SHA1/SHA256, CVE ids. Refangs hxxp/[.] first. defang=true
prints them defanged for reports; record=true saves each as an ioc record with its source.""",
    params={
        "text": {"type": "string"},
        "path": {"type": "string"},
        "include_private": {"type": "boolean"},
        "defang": {"type": "boolean"},
        "record": {"type": "boolean"},
    },
)
def ioc(ctx: ToolContext, text: str = "", path: str = "", include_private: bool = False, defang: bool = False,
        record: bool = False) -> ToolResult:
    source = "text"
    if path:
        p = ctx.resolve(path)
        if not p.is_file():
            raise ToolError(f"{p} does not exist")
        text += "\n" + p.read_bytes()[:20_000_000].decode("utf-8", "replace")
        source = p.name
    if not text.strip():
        raise ToolError("give text or path")
    found = extract_iocs(text, include_private)
    if not found:
        return ToolResult("no indicators found")
    out = []
    n = 0
    for kind, vals in found.items():
        out.append(f"{kind} ({len(vals)}):")
        for v in vals[:200]:
            out.append("  " + (_defang(v) if defang else v))
            if record:
                add_record(ctx, {"kind": "ioc", "title": v, "evidence": f"{kind} in {source}", "confidence": "observed"})
            n += 1
    if record:
        out.append(f"recorded {n} iocs")
    return ToolResult("\n".join(out), summary=f"{sum(len(v) for v in found.values())} iocs")


# ---------------------------------------------------------------- yara


@tool(
    "yara_scan",
    """Compile a YARA rule (inline text or file) and scan a file or folder; shows matching rules
and string offsets, or the compiler error. Use to write and test detection rules: check it
matches the malicious sample AND does not match benign files.""",
    params={
        "target": {"type": "string", "description": "File or directory to scan"},
        "rule": {"type": "string", "description": "Inline YARA rule text"},
        "rule_path": {"type": "string", "description": "Path to a .yar file"},
    },
    required=["target"],
)
def yara_scan(ctx: ToolContext, target: str, rule: str = "", rule_path: str = "") -> ToolResult:
    if not shutil.which("yara"):
        raise ToolError("yara not installed (brew install yara)")
    if rule:
        rp = ctx.session_dir / f"rule_{abs(hash(rule)) % 10**8}.yar"
        rp.write_text(rule)
    elif rule_path:
        rp = ctx.resolve(rule_path)
    else:
        raise ToolError("give rule or rule_path")
    t = ctx.resolve(target)
    argv = ["yara", "-s", "-w"] + (["-r"] if t.is_dir() else []) + [str(rp), str(t)]
    proc = subprocess.run(argv, capture_output=True, text=True, errors="replace", timeout=300, env=child_env())
    if proc.returncode != 0:
        return ToolResult(f"yara error (rule saved at {rp}):\n{proc.stderr.strip()}", is_error=True, summary="compile error")
    out = proc.stdout.strip()
    matched = {l.split()[1] for l in out.splitlines() if l and not l.startswith("0x") and len(l.split()) > 1}
    return ToolResult((out or "no matches") + f"\n(rule file: {rp})", summary=f"{len(matched)} files matched")


SOC_RECORD = make_record_tool(["fact", "finding", "ioc"])
SOC_REPORT = make_report_tool(["incident", "hunt"])

SOC_TOOLS = [siem, logs, sigma, ioc, yara_scan, SOC_RECORD, SOC_REPORT]
