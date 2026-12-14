"""bsoc tools: log exports, Sigma, IOCs, SIEM request shapes (against a local mock server)."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from biss_harness.agent import Agent, NullUI
from biss_harness.config import Config
from biss_harness.tools import soc as soc_tools
from biss_harness.tools.base import ToolContext


@pytest.fixture(autouse=True)
def _isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("BISS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(soc_tools, "CONFIG_DIR", tmp_path / "cfg")
    from biss_harness import config as config_mod
    monkeypatch.setattr(config_mod, "CONFIG_DIR", tmp_path / "cfg")
    for k in ("BISS_SPLUNK_URL", "BISS_SPLUNK_TOKEN", "BISS_ELASTIC_URL", "BISS_ELASTIC_API_KEY"):
        monkeypatch.delenv(k, raising=False)


def make(tmp_path):
    from biss_harness.profiles import soc
    agent = Agent(Config.load("soc"), soc.profile(), NullUI(), tmp_path)
    return agent, ToolContext(agent, tmp_path, agent.session_dir)


def run(agent, ctx, name, **kw):
    return agent.tools[name].run(ctx, kw)


def test_profiles_split():
    from biss_harness.profiles import ctf, soc
    c, s = ctf.profile(), soc.profile()
    ctf_tools = {t.name for t in c.tools}
    soc_tools_ = {t.name for t in s.tools}
    assert {"siem", "logs", "sigma", "ioc", "yara_scan"} <= soc_tools_
    assert not ({"siem", "logs", "sigma", "ioc", "yara_scan"} & ctf_tools)
    assert "flags" in ctf_tools and "flags" not in soc_tools_
    rec = {t.name: t for t in s.tools}["record"].params["kind"]["enum"]
    assert "flag" not in rec and "ioc" in rec
    assert "ioc" not in {t.name: t for t in c.tools}["record"].params["kind"]["enum"]


def test_logs_splunk_export_windows(tmp_path):
    agent, ctx = make(tmp_path)
    rows = [{"preview": False, "offset": i, "result": {"_time": f"2026-03-01T10:{i:02d}:00.000+00:00", "EventCode": "4625",
                                                       "Account_Name": ["-", f"user{i % 7}"], "Source_Network_Address": "198.51.100.23"}}
            for i in range(30)]
    rows.append({"preview": False, "offset": 30, "result": {"_time": "2026-03-01T10:45:00.000+00:00", "EventCode": "4624",
                                                            "Account_Name": ["-", "user3"], "Source_Network_Address": "198.51.100.23",
                                                            "Logon_Type": "3"}})
    (tmp_path / "export.json").write_text("\n".join(json.dumps(r) for r in rows))
    r = run(agent, ctx, "logs", path="export.json", action="failed_logins")
    assert "30" in r.text and "198.51.100.23" in r.text and "possible brute-force success" in r.text
    assert "user3" in r.text and "password spraying" in r.text
    top = run(agent, ctx, "logs", path="export.json", action="top", field="EventCode")
    assert "4625" in top.text


def test_logs_elastic_hits_ecs(tmp_path):
    agent, ctx = make(tmp_path)
    hits = [{"_index": "logs-x", "_source": {"@timestamp": "2026-03-02T08:00:00Z", "event": {"code": "4625", "outcome": "failure"},
                                             "source": {"ip": "203.0.113.9"}, "user": {"name": "admin"}}} for _ in range(5)]
    resp = {"took": 3, "hits": {"total": {"value": 5}, "hits": hits}}
    (tmp_path / "pretty.json").write_text(json.dumps(resp, indent=2))
    (tmp_path / "compact.json").write_text(json.dumps(resp))  # plain curl output: one line
    for name in ("pretty.json", "compact.json"):
        s = run(agent, ctx, "logs", path=name, action="summary")
        assert "records: 5" in s.text and "source.ip" in s.text, name
        t = run(agent, ctx, "logs", path=name, action="top", field="source.ip")
        assert "203.0.113.9" in t.text
        f = run(agent, ctx, "logs", path=name, action="failed_logins")
        assert "failed attempts: 5" in f.text and "admin" in f.text and "{'name'" not in f.text, f.text


SIGMA = """
title: Encoded PowerShell from Office
logsource: {product: windows, category: process_creation}
detection:
  sel_parent:
    ParentImage|endswith: ['\\winword.exe', '\\excel.exe']
  sel_child:
    Image|endswith: '\\powershell.exe'
    CommandLine|contains: [' -enc ', ' -EncodedCommand ']
  filter_admin:
    User: 'CORP\\svc_admin'
  condition: sel_parent and sel_child and not filter_admin
level: high
"""


def test_sigma_check_test_convert(tmp_path):
    agent, ctx = make(tmp_path)
    ev = [
        {"ParentImage": "C:\\Program Files\\Office\\WINWORD.EXE", "Image": "C:\\Windows\\System32\\powershell.exe",
         "CommandLine": "powershell.exe -nop -enc SQBFAFgA", "User": "CORP\\bob"},
        {"ParentImage": "C:\\Program Files\\Office\\EXCEL.EXE", "Image": "C:\\Windows\\System32\\powershell.exe",
         "CommandLine": "powershell -enc AAAA ", "User": "CORP\\svc_admin"},
        {"ParentImage": "C:\\Windows\\explorer.exe", "Image": "C:\\Windows\\System32\\powershell.exe",
         "CommandLine": "powershell -enc AAAA", "User": "CORP\\bob"},
    ]
    (tmp_path / "ev.jsonl").write_text("\n".join(json.dumps(e) for e in ev))
    c = run(agent, ctx, "sigma", action="check", rule=SIGMA)
    assert "valid" in c.text and "ParentImage" in c.text
    t = run(agent, ctx, "sigma", action="test", rule=SIGMA, path="ev.jsonl")
    assert t.text.startswith("1 of 3 events match") and "SQBFAFgA" in t.text
    spl = run(agent, ctx, "sigma", action="convert", rule=SIGMA, target="splunk", index="sysmon")
    assert "index=sysmon" in spl.text and 'ParentImage="*\\\\winword.exe"' in spl.text and "NOT" in spl.text
    esql = run(agent, ctx, "sigma", action="convert", rule=SIGMA, target="esql",
               field_map={"Image": "process.executable", "ParentImage": "process.parent.executable"})
    assert 'TO_LOWER(process.parent.executable) LIKE """*\\\\winword.exe"""' in esql.text, esql.text
    assert 'TO_LOWER(User) == "corp\\\\svc_admin"' in esql.text, esql.text
    as_str = run(agent, ctx, "sigma", action="convert", rule=SIGMA, target="esql",
                 field_map='{"Image": "process.executable"}')
    assert "process.executable" in as_str.text and not as_str.is_error
    lucene = run(agent, ctx, "sigma", action="convert", rule=SIGMA, target="lucene")
    assert "ParentImage:*\\\\winword.exe" in lucene.text, lucene.text
    bad = run(agent, ctx, "sigma", action="check", rule="title: x\ndetection:\n  sel: {a|bogus: 1}\n  condition: sel and nope\n")
    assert "logsource" in bad.text and "bogus" in bad.text and "nope" in bad.text


def test_sigma_one_of_and_keywords():
    rule, trees, problems, _ = soc_tools.parse_sigma(
        "title: t\nlogsource: {product: linux}\ndetection:\n  sel_a: {x: 1}\n  sel_b: {y|re: '^ab+c$'}\n"
        "  kw: ['evil.sh']\n  condition: 1 of sel_* or kw\n")
    assert not problems
    det = rule["detection"]
    match = lambda row: soc_tools._eval(trees[0], row, det, json.dumps(row))  # noqa: E731
    assert match({"y": "abbbc"}) and match({"x": 1}) and match({"cmd": "curl x | sh evil.sh"})
    assert not match({"y": "abd"})


def test_ioc_extract(tmp_path):
    agent, ctx = make(tmp_path)
    text = ("Beacon to hxxps://evil-cdn[.]example[.]com/a.php from 10.0.0.5 and 185.220.101.4, dropper "
            "d41d8cd98f00b204e9800998ecf8427e, see CVE-2024-3400, mail ops@bad-domain.net, file invoice.exe")
    r = run(agent, ctx, "ioc", text=text, record=True)
    assert "https://evil-cdn.example.com/a.php" in r.text and "185.220.101.4" in r.text
    assert "10.0.0.5" not in r.text and "invoice.exe" not in r.text
    assert "CVE-2024-3400" in r.text and "d41d8cd98f00b204e9800998ecf8427e" in r.text
    assert any(rec["kind"] == "ioc" for rec in agent.state["records"])
    d = run(agent, ctx, "ioc", text=text, defang=True)
    assert "185[.]220[.]101[.]4" in d.text


# ------------------------------------------------------------------ SIEM request shapes (mock server)

class _Mock(BaseHTTPRequestHandler):
    seen: list = []

    def log_message(self, *a):
        pass

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n).decode() if n else ""

    def _send(self, code, payload, ctype="application/json"):
        data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlparse(self.path)
        _Mock.seen.append(("GET", u.path, parse_qs(u.query), "", self.headers.get("Authorization")))
        if u.path == "/services/server/info":
            return self._send(200, {"entry": [{"content": {"version": "9.3.0"}}]})
        if u.path == "/services/data/indexes":
            return self._send(200, {"entry": [{"name": "wineventlog", "content": {"totalEventCount": 42}},
                                              {"name": "_internal", "content": {}}]})
        if u.path == "/_cat/indices":
            return self._send(200, [{"index": ".ds-logs-win-000001", "docs.count": "9"}, {"index": "old", "docs.count": "1"}])
        if u.path.startswith("/_resolve/index"):
            return self._send(200, {"data_streams": [{"name": "logs-win", "backing_indices": [".ds-logs-win-000001"]}]})
        return self._send(404, {"error": "nope"})

    def do_POST(self):
        u = urlparse(self.path)
        body = self._body()
        _Mock.seen.append(("POST", u.path, parse_qs(u.query), body, self.headers.get("Authorization")))
        if u.path == "/services/search/v2/jobs/export":
            return self._send(404, b"not here", "text/plain")  # behave like Splunk < 9.0.2
        if u.path == "/services/search/jobs/export":
            lines = [{"preview": False, "offset": 0, "result": {"src": "198.51.100.23", "count": "31"}},
                     {"preview": False, "offset": 1, "lastrow": True, "result": {"src": "192.0.2.5", "count": "2"}}]
            return self._send(200, "\n".join(json.dumps(x) for x in lines).encode(), "application/json")
        if u.path == "/_query":
            return self._send(200, {"columns": [{"name": "c", "type": "long"}, {"name": "source.ip", "type": "ip"}],
                                    "values": [[31, "198.51.100.23"], [2, "192.0.2.5"]]})
        if u.path.endswith("/_search"):
            return self._send(200, {"hits": {"total": {"value": 1}, "hits": [{"_index": "logs-win", "_source": {"a": 1}}]}})
        return self._send(404, {"error": "nope"})


@pytest.fixture
def mock_siem():
    _Mock.seen = []
    srv = HTTPServer(("127.0.0.1", 0), _Mock)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_siem_splunk(tmp_path, monkeypatch, mock_siem):
    monkeypatch.setenv("BISS_SPLUNK_URL", mock_siem)
    monkeypatch.setenv("BISS_SPLUNK_TOKEN", "tok-secret-123456")
    agent, ctx = make(tmp_path)
    st = run(agent, ctx, "siem", action="status")
    assert "version 9.3.0" in st.text and "tok-secret" not in st.text
    ix = run(agent, ctx, "siem", action="indexes")
    assert "wineventlog" in ix.text and "_internal" not in ix.text
    r = run(agent, ctx, "siem", action="search", query="index=wineventlog EventCode=4625 | stats count by src",
            earliest="-7d", limit=10)
    assert "198.51.100.23" in r.text and "2 rows" in r.text
    post = [s for s in _Mock.seen if s[1] == "/services/search/jobs/export"][-1]
    form = parse_qs(post[3])
    assert form["search"][0].startswith("search index=wineventlog") and form["search"][0].endswith("| head 11")
    assert form["earliest_time"] == ["-7d"] and form["output_mode"] == ["json"]
    assert post[4] == "Bearer tok-secret-123456"
    saved = r.text.split("saved ")[1].split("\n")[0]
    assert len(open(saved).read().splitlines()) == 2
    for q in ("index=x | delete", "index=x | outputlookup bad.csv", "| rest /services/apps/local",
              "index=x [| script evil]", "index=x | sendemail to=a@b.c"):
        res = run(agent, ctx, "siem", action="search", query=q)
        assert res.is_error and "refused" in res.text, q
    for q in ("| savedsearch nightly_cleanup", "index=main | summaryindex index=x", "index=a | stash"):
        res = run(agent, ctx, "siem", action="search", query=q)
        assert res.is_error and "refused" in res.text, q


def test_siem_elastic(tmp_path, monkeypatch, mock_siem):
    monkeypatch.setenv("BISS_ELASTIC_URL", mock_siem)
    monkeypatch.setenv("BISS_ELASTIC_API_KEY", "a2V5OnNlY3JldA==")
    agent, ctx = make(tmp_path)
    ix = run(agent, ctx, "siem", action="indexes")
    assert "logs-win" in ix.text and "data stream" in ix.text and "| 9" in ix.text and "old" in ix.text
    r = run(agent, ctx, "siem", action="search", query='FROM logs-* | WHERE event.code == "4625" | STATS c = COUNT(*) BY source.ip',
            earliest="now-1d", limit=5)
    assert "198.51.100.23" in r.text
    q = [s for s in _Mock.seen if s[1] == "/_query"][-1]
    body = json.loads(q[3])
    assert body["query"].endswith("| LIMIT 6") and body["filter"]["range"]["@timestamp"]["gte"] == "now-1d"
    assert q[4] == "ApiKey a2V5OnNlY3JldA=="
    lu = run(agent, ctx, "siem", action="search", language="lucene", index="logs-*", query="event.code:4625")
    assert "1 total hits" in lu.text
    assert run(agent, ctx, "siem", action="search", language="lucene", index="_all/../_cluster", query="x").is_error


def test_siem_unconfigured(tmp_path):
    agent, ctx = make(tmp_path)
    assert "no SIEM configured" in run(agent, ctx, "siem", action="status").text
    res = run(agent, ctx, "siem", action="search", query="x")
    assert res.is_error and "no SIEM configured" in res.text


def test_sigma_windash_convert_matches_test(tmp_path):
    agent, ctx = make(tmp_path)
    rule = ("title: t\nlogsource: {product: windows}\ndetection:\n  sel:\n"
            "    CommandLine|windash|contains: ' -urlcache '\n  condition: sel\n")
    ev = [{"CommandLine": "certutil -urlcache -f http://x/a a"}, {"CommandLine": "certutil /urlcache /f http://x/a a"},
          {"CommandLine": "certutil \u2013urlcache x"}, {"CommandLine": "certutil -hashfile a"}]
    (tmp_path / "ev.jsonl").write_text("\n".join(json.dumps(e) for e in ev))
    t = run(agent, ctx, "sigma", action="test", rule=rule, path="ev.jsonl")
    assert t.text.startswith("3 of 4 events match"), t.text
    spl = run(agent, ctx, "sigma", action="convert", rule=rule, target="splunk").text
    for variant in ('"* -urlcache *"', '"* /urlcache *"', '"* \u2013urlcache *"', '"* \u2014urlcache *"'):
        assert f"CommandLine={variant}" in spl, spl


def test_child_env_strips_siem_secrets(tmp_path, monkeypatch):
    from biss_harness.config import child_env
    (tmp_path / "cfg").mkdir()
    (tmp_path / "cfg" / "soc.toml").write_text('[splunk]\nurl = "https://s:8089"\ntoken_env = "MY_SPLUNK_RO"\n')
    monkeypatch.setenv("MY_SPLUNK_RO", "tok-ABCDEF123456")
    monkeypatch.setenv("BISS_ELASTIC_API_KEY", "key-XYZ987654321")
    monkeypatch.setenv("UNRELATED_VAR", "keep-me")
    env = child_env()
    assert "MY_SPLUNK_RO" not in env and "BISS_ELASTIC_API_KEY" not in env and env["UNRELATED_VAR"] == "keep-me"
    agent, ctx = make(tmp_path)
    out = run(agent, ctx, "bash", command="env; echo done")
    assert "done" in out.text and "keep-me" in out.text
    assert "tok-ABCDEF123456" not in out.text and "key-XYZ987654321" not in out.text


def test_sigma_re_is_search(tmp_path):
    agent, ctx = make(tmp_path)
    rule = ("title: t\nlogsource: {product: windows}\ndetection:\n  sel:\n"
            "    CommandLine|re: '(?i)https?://'\n  condition: sel\n")
    (tmp_path / "ev.jsonl").write_text(json.dumps({"CommandLine": "certutil -urlcache -f HTTP://x/a a"}) + "\n"
                                       + json.dumps({"CommandLine": "certutil -hashfile a"}))
    t = run(agent, ctx, "sigma", action="test", rule=rule, path="ev.jsonl")
    assert t.text.startswith("1 of 2 events match"), t.text
    plain = rule.replace("(?i)", "")
    esql = run(agent, ctx, "sigma", action="convert", rule=plain, target="esql").text
    assert 'CommandLine RLIKE """.*https?://.*"""' in esql, esql
    assert run(agent, ctx, "sigma", action="convert", rule=rule, target="esql").is_error
