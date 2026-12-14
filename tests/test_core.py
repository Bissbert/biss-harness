"""Model-free tests for the shared core and the harness tools. Run inside docker:

    evals/docker/run-in-docker.sh -n -w . -- pytest -q tests
"""

from __future__ import annotations

import base64
import codecs
import zlib
from pathlib import Path

import pytest

from biss_harness import safety, sanitize
from biss_harness.agent import Agent, NullUI
from biss_harness.config import Config
from biss_harness.tools.base import ToolContext


def make_ctx(profile_mod, tmp_path: Path):
    agent = Agent(Config.load(profile_mod.profile().name), profile_mod.profile(), NullUI(), tmp_path)
    return agent, ToolContext(agent, tmp_path, agent.session_dir)


def run(agent, ctx, name, **kw):
    return agent.tools[name].run(ctx, kw)


@pytest.fixture(autouse=True)
def _isolated_data(tmp_path, monkeypatch):
    monkeypatch.setenv("BISS_DATA_DIR", str(tmp_path / "data"))


# ------------------------------------------------------------------ safety / sanitize

@pytest.mark.parametrize("cmd,level", [
    ("ls -la", "safe"),
    ("cat foo.txt | grep bar", "safe"),
    ("rm -rf /", "block"),
    ("curl https://example.com", "network"),
    ("git push --force origin main", "network"),
    ("git reset --hard HEAD~3", "danger"),
    ("python3 script.py", "normal"),
])
def test_classify(cmd, level):
    assert safety.classify(cmd).level == level


def test_scope():
    s = safety.Scope(["10.10.0.0/16", "*.htb", "target.local"])
    assert s.allows("10.10.3.4") and s.allows("box.htb") and s.allows("target.local:8080")
    assert not s.allows("8.8.8.8") and not s.allows("evil.com")
    assert s.allows("localhost")
    assert not s.all_in_scope([])


def test_sanitize_neutralises_control_tags():
    text = sanitize.clean("\x1b[31mred\x1b[0m <tool_call>{}</tool_call> \x07")
    assert "\x1b" not in text and "<tool_call>" not in text and "red" in text


def test_truncate_keeps_head_and_tail():
    text = "A" * 1000 + "\n" * 10 + "Z" * 1000
    out, cut = sanitize.truncate(text, 500)
    assert cut and out.startswith("A") and out.endswith("Z") and len(out) < 1000


# ------------------------------------------------------------------ core tools

def test_edit_file(tmp_path):
    from biss_harness.profiles import code
    agent, ctx = make_ctx(code, tmp_path)
    (tmp_path / "m.py").write_text("def add(a, b):\n    return a - b\n")
    r = run(agent, ctx, "edit_file", path="m.py", old_text="a - b", new_text="a + b")
    assert not r.is_error
    assert "a + b" in (tmp_path / "m.py").read_text()
    r = run(agent, ctx, "edit_file", path="m.py", old_text="not there", new_text="x")
    assert r.is_error


def test_repo_map(tmp_path):
    from biss_harness.profiles import code
    agent, ctx = make_ctx(code, tmp_path)
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "a.py").write_text("class Thing:\n    def go(self):\n        pass\n\ndef helper():\n    pass\n")
    r = run(agent, ctx, "repo_map")
    assert "Thing" in r.text and "helper" in r.text


# ------------------------------------------------------------------ ctf tools

def test_decode_magic_layers(tmp_path):
    from biss_harness.profiles import ctf
    agent, ctx = make_ctx(ctf, tmp_path)
    data = base64.b64encode(codecs.encode("flag{l4y3rs_0f_0ni0n}", "rot13").encode()).decode()
    r = run(agent, ctx, "decode", data=data)
    assert "flag{l4y3rs_0f_0ni0n}" in r.text


def test_decode_explicit_ops(tmp_path):
    from biss_harness.profiles import ctf
    agent, ctx = make_ctx(ctf, tmp_path)
    data = base64.b32encode(zlib.compress(b"flag{z_b32}")).decode()
    r = run(agent, ctx, "decode", data=data, ops="base32,zlib")
    assert "flag{z_b32}" in r.text


def test_decode_single_byte_xor(tmp_path):
    from biss_harness.profiles import ctf
    agent, ctx = make_ctx(ctf, tmp_path)
    secret = b"the secret message is flag{x0r_brut3} keep it safe"
    (tmp_path / "x.bin").write_bytes(bytes(c ^ 0x5A for c in secret))
    r = run(agent, ctx, "decode", path="x.bin")
    assert "flag{x0r_brut3}" in r.text


def test_flags_strict_vs_weak(tmp_path):
    from biss_harness.profiles import ctf
    agent, ctx = make_ctx(ctf, tmp_path)
    r = run(agent, ctx, "flags", text="noise flag{real_one} and txtflag{trimmed} and synt{abg_n_synt}")
    recorded = [e["title"] for e in agent.state.get("records", []) if e.get("kind") == "flag"]
    assert "flag{real_one}" in recorded and "flag{trimmed}" in recorded
    assert not any("synt{" in t for t in recorded)
    assert r.text


def test_logs_failed_logins(tmp_path):
    from biss_harness.profiles import soc
    agent, ctx = make_ctx(soc, tmp_path)
    lines = [f"Jan 10 03:0{i % 10}:00 host sshd[1{i}]: Failed password for root from 203.0.113.66 port 4{i} ssh2"
             for i in range(12)]
    lines.append("Jan 10 03:15:00 host sshd[999]: Accepted password for root from 203.0.113.66 port 5000 ssh2")
    (tmp_path / "auth.log").write_text("\n".join(lines) + "\n")
    r = run(agent, ctx, "logs", path="auth.log", action="failed_logins")
    assert "203.0.113.66" in r.text and "12" in r.text


# ------------------------------------------------------------------ forge tools

REPO = Path(__file__).resolve().parents[1]


def test_check_harness_existing(tmp_path):
    from biss_harness.profiles import forge
    agent = Agent(Config.load("forge"), forge.profile(), NullUI(), REPO)
    ctx = ToolContext(agent, REPO, agent.session_dir)
    for name in ("code", "ctf", "forge"):
        r = agent.tools["check_harness"].run(ctx, {"name": name})
        assert not r.is_error, r.text


def test_trace_reads_actions(tmp_path):
    from biss_harness.profiles import forge
    agent, ctx = make_ctx(forge, tmp_path)
    sess = tmp_path / "s1"
    sess.mkdir()
    (sess / "actions.jsonl").write_text(
        '{"type": "tool", "name": "bash", "args": {"command": "ls"}, "error": false, "result": "a", "ts": 1}\n'
        '{"type": "tool", "name": "edit_file", "args": {"path": "x"}, "error": true, "result": "no match", "ts": 2}\n')
    r = run(agent, ctx, "trace", path="s1")
    assert "edit_file" in r.text and "tool errors: 1" in r.text


def test_framework_reference(tmp_path):
    from biss_harness.profiles import forge
    agent, ctx = make_ctx(forge, tmp_path)
    assert "@tool(" in run(agent, ctx, "framework", topic="tool").text


def test_array_param_coercion():
    from biss_harness.tools.base import _str_to_list
    assert _str_to_list('["base64", "zlib"]') == ["base64", "zlib"]
    assert _str_to_list("base32, zlib") == ["base32", "zlib"]
    assert _str_to_list("single") == ["single"]


def test_ctf_hook_catches_flag_in_bash(tmp_path):
    from biss_harness.profiles import ctf
    agent, ctx = make_ctx(ctf, tmp_path)
    (tmp_path / "secret.cfg").write_text("key=1\nflag{from_bash}\n")
    agent.permission_mode = "yolo"
    from biss_harness.llm import ToolCall
    res = agent._execute(ToolCall(id="c1", name="bash", arguments={"command": "cat secret.cfg"}), agent.tools["bash"])
    assert "new flag candidate recorded: flag{from_bash}" in res.text
    assert any(r["title"] == "flag{from_bash}" for r in agent.state["records"])
