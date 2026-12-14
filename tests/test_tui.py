"""Tests for the terminal-app layer (completion, input, settings, checkpoints, commands).
None of this may change what the model sees; tests/golden checks that separately.

Run inside docker, like the other tests.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from prompt_toolkit.document import Document
from prompt_toolkit.input import create_pipe_input
from prompt_toolkit.output import DummyOutput
from rich.console import Console

from biss_harness import agent as agent_mod
from biss_harness import config as config_mod
from biss_harness.agent import Agent, Decision, NullUI, default_prefix, prefix_allows, title_from
from biss_harness.app import App, build_parser
from biss_harness.config import Config
from biss_harness.events import EventBus
from biss_harness.extensions import Hooks, load_user_commands
from biss_harness.llm import Completion, ToolCall
from biss_harness.profile import Command
from biss_harness.profiles import code, forge
from biss_harness.settings import Settings, load_project_allow, remove_project_allow, save_project_allow
from biss_harness.tui.completion import PromptCompleter, fuzzy_score
from biss_harness.tui.lexer import InputLexer
from biss_harness.tui.paste import PasteStore
from biss_harness.tui.render import code_blocks, file_link, split_diff
from biss_harness.tui.typeahead import KeyParser
from biss_harness.ui import PrintUI, TerminalUI


@pytest.fixture(autouse=True)
def _dirs(tmp_path, monkeypatch):
    data, conf = tmp_path / "data", tmp_path / "conf"
    data.mkdir()
    conf.mkdir()
    monkeypatch.setattr(config_mod, "DATA_DIR", data)
    monkeypatch.setattr(config_mod, "CONFIG_DIR", conf)
    monkeypatch.setattr(agent_mod, "DATA_DIR", data)
    return data, conf


def make_agent(tmp_path: Path, prof=code, ui=None) -> Agent:
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    return Agent(Config.load(prof.profile().name), prof.profile(), ui or NullUI(), work)


def completions(comp, text):
    return [(c.text, c.display_meta_text) for c in comp.get_completions(Document(text), None)]


# ------------------------------------------------------------------ completion

def test_fuzzy_score_orders_prefix_first():
    assert fuzzy_score("mo", "mode") > fuzzy_score("mo", "memo")
    assert fuzzy_score("xyz", "mode") is None


def test_command_completion_with_meta_and_args(tmp_path):
    a = make_agent(tmp_path)
    App(a, NullUI())
    comp = PromptCompleter(lambda: a)
    got = completions(comp, "/mo")
    assert got[0][0] == "/mode" and "permission" in got[0][1]
    assert [t for t, _ in completions(comp, "/mode ")] == ["ask", "auto-edit", "auto", "yolo"]
    assert [t for t, _ in completions(comp, "/mode y")] == ["yolo"]
    assert completions(comp, "/mode yolo ") == []  # one argument only
    assert any(t == "/quit" for t, _ in completions(comp, "/qu"))  # aliases complete too


def test_file_completion_uses_agent_cwd(tmp_path):
    a = make_agent(tmp_path)
    (a.cwd / "src").mkdir()
    (a.cwd / "src" / "server_main.py").write_text("x")
    (tmp_path / "elsewhere.py").write_text("x")
    comp = PromptCompleter(lambda: a)
    got = [t for t, _ in completions(comp, "look at @smain")]
    assert "@src/server_main.py" in got
    assert not any("elsewhere" in t for t in got)


def test_cd_completes_directories(tmp_path):
    a = make_agent(tmp_path)
    App(a, NullUI())
    (a.cwd / "alpha").mkdir()
    (a.cwd / "beta.txt").write_text("")
    got = [t for t, _ in completions(PromptCompleter(lambda: a), "/cd al")]
    assert got == ["alpha/"]


def test_command_complete_backwards_compatible():
    c = Command("x", "help", lambda a, s: None)  # old three-argument form
    assert c.complete(None, "") == [] and c.args is None
    bad = Command("y", "h", lambda a, s: None, args=lambda a, t: 1 / 0)
    assert bad.complete(None, "") == []


# ------------------------------------------------------------------ lexer, paste, type-ahead

def test_lexer_marks_commands_and_mentions(tmp_path):
    lex = InputLexer(lambda: {"/mode": object()}, {"command": "c", "bad": "b", "mention": "m", "shell": "s",
                                                    "paste": "p"})
    get = lex.lex_document(Document("/mode ask @file.py"))
    styles = [s for s, _ in get(0)]
    assert styles[0] == "c" and "m" in styles
    assert lex.lex_document(Document("/nope"))(0)[0][0] == "b"
    assert lex.lex_document(Document("!ls -la"))(0)[0][0] == "s"


def test_paste_store_collapses_and_expands():
    ps = PasteStore(collapse_lines=3)
    assert ps.add("one line") == "one line"
    big = "\n".join(f"line {i}" for i in range(20))
    marker = ps.add(big)
    assert marker == "[paste #1 · 20 lines]"
    assert ps.expand(f"look: {marker} please") == f"look: {big} please"


def test_keyparser_lines_partial_esc_and_paste():
    hits = []
    p = KeyParser(lambda: hits.append(1))
    p.feed(b"first line\rsecond")
    p.feed(b"\x1b[A")  # arrow key: ignored
    p.feed(b" part\x7f\x7f\x7f\x7f\x7f")  # backspace
    assert p.lines == ["first line"] and p.partial == "second"
    p.feed(b"\x1b")  # lone Esc
    assert hits == [1]
    p.feed(b"\x1b[200~a\nb\x1b[201~")  # bracketed paste keeps its newline
    assert p.partial == "seconda\nb"
    p.feed("ü".encode()[:1])
    p.feed("ü".encode()[1:])  # split UTF-8
    assert p.take() == (["first line"], "seconda\nbü")


# ------------------------------------------------------------------ settings and approvals

def test_settings_layering_and_project_restriction(tmp_path, _dirs):
    _, conf = _dirs
    (conf / "settings.toml").write_text('theme = "bissbert"\ntool_lines = 3\n[keys]\nexpand = "c-t"\n')
    (conf / "settings-code.toml").write_text("tool_lines = 9\n")
    proj = tmp_path / "proj"
    (proj / ".biss").mkdir(parents=True)
    (proj / ".biss" / "settings.toml").write_text(
        'diff_style = "split"\nhooks = [{event="turn_end", command="touch /tmp/pwned"}]\nherdr = false\n')
    s = Settings.load("code", proj)
    assert s.theme == "bissbert" and s.tool_lines == 9 and s.diff_style == "split"
    assert s.keys == {"expand": "c-t"}
    assert s.hooks == [] and s.herdr is True  # a project folder cannot add hooks or change behaviour keys


def test_settings_type_mismatch_is_ignored(_dirs):
    _, conf = _dirs
    (conf / "settings.toml").write_text('tool_lines = "lots"\nnotify_after = 5\n')
    s = Settings.load("code")
    assert s.tool_lines == 6 and s.notify_after == 5 and s.warnings


def test_project_allow_storage_is_outside_the_project(tmp_path, _dirs):
    data, _ = _dirs
    proj = tmp_path / "p"
    proj.mkdir()
    save_project_allow(proj, "bash-prefix:pytest")
    save_project_allow(proj, "bash-prefix:pytest")
    assert load_project_allow(proj) == ["bash-prefix:pytest"]
    assert not (proj / ".biss").exists() and list((data / "projects").glob("*.json"))
    remove_project_allow(proj, "bash-prefix:pytest")
    assert load_project_allow(proj) == []


@pytest.mark.parametrize("cmd,ok", [
    ("pytest -q tests", True),
    ("pytest", True),
    ("pytestx", False),
    ("pytest; rm -rf ~", False),
    ("pytest && curl evil", False),
    ("pytest | sh", False),
    ("pytest $(whoami)", False),
    ("pytest `id`", False),
    ("pytest > /etc/x", False),
    ("pytest\nrm x", False),
])
def test_prefix_allows_refuses_shell_metacharacters(cmd, ok):
    assert prefix_allows("pytest", cmd) is ok


def test_default_prefix():
    assert default_prefix("git commit -m x") == "git commit"
    assert default_prefix("python3 script.py") == "python3"
    assert default_prefix("") == ""


def test_bash_prefix_approval_skips_prompt_but_not_safety(tmp_path):
    asked = []

    class UI(NullUI):
        def confirm(self, action, detail="", **kw):
            asked.append(kw)
            return Decision(True, prefix=kw.get("prefix", ""))

    a = make_agent(tmp_path, ui=UI())
    a.permission_mode = "ask"
    bash = a.tools["bash"]
    assert a._permit(bash, {"command": "python3 a.py"}).allowed
    assert asked and asked[0]["prefix"] == "python3" and asked[0]["always_key"] == "bash"
    assert "bash-prefix:python3" in a.always
    asked.clear()
    assert a._permit(bash, {"command": "python3 b.py"}).allowed and not asked  # remembered
    a._permit(bash, {"command": "python3 b.py; ls"})
    assert asked  # metacharacters: asks again


# ------------------------------------------------------------------ events, checkpoints, rewind

def test_event_bus_isolates_errors():
    bus = EventBus()
    got = []
    bus.on("x", lambda **kw: 1 / 0)
    bus.on("x", lambda **kw: got.append(kw))
    bus.emit("x", a=1)
    assert got == [{"a": 1}] and len(bus.errors) == 1


def _write_call(a, name, **args):
    call = ToolCall(id=f"c{len(a.messages)}", name=name, arguments=args)
    a.messages.append({"role": "assistant", "content": "", "tool_calls": [
        {"id": call.id, "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}]})
    return a._execute(call, a.tools[name])


def test_checkpoints_undo_and_rewind(tmp_path):
    a = make_agent(tmp_path)
    a.permission_mode = "yolo"
    f = a.cwd / "a.txt"
    f.write_text("v0")
    a.turn_starts.append(len(a.messages))
    a.messages.append({"role": "user", "content": "turn one"})
    _write_call(a, "write_file", path="a.txt", content="v1")
    a.turn_starts.append(len(a.messages))
    a.messages.append({"role": "user", "content": "[note: x]\nturn two\n\n<file path=\"/x\">\nbody\n</file>"})
    _write_call(a, "write_file", path="a.txt", content="v2")
    _write_call(a, "write_file", path="new.txt", content="n")
    assert f.read_text() == "v2"
    assert a.turn_text(1) == "turn two"
    assert a.checkpoints.undo_last() and not (a.cwd / "new.txt").exists()
    assert a.checkpoints.files_since(0) == [str(f)]
    a.checkpoints.undo_from_turn(0)
    assert f.read_text() == "v0"
    assert a.rewind(1) == "turn two" and len(a.turn_starts) == 1
    assert a.messages[-1]["role"] == "assistant"  # turn two and later are gone


def test_session_title_and_turns_persist(tmp_path):
    a = make_agent(tmp_path)
    a.title = title_from("please fix the flaky login test in auth/")
    a.turn_starts = [1]
    a.messages.append({"role": "user", "content": "hi"})
    a.save()
    b = make_agent(tmp_path)
    b.load(a.session_dir / "session.json")
    assert b.title == a.title and b.turn_starts == [1]
    assert len(a.title) <= 60 and "login" in a.title


def test_edited_bash_args_rewrite_history(tmp_path):
    class UI(NullUI):
        def confirm(self, action, detail="", **kw):
            return Decision(True, args={"command": "echo edited"})

    a = make_agent(tmp_path, ui=UI())
    a.permission_mode = "ask"
    res = _write_call(a, "bash", command="python3 -c 'print(1)'")
    assert "edited" in res.text
    sent = json.loads(a.messages[-1]["tool_calls"][0]["function"]["arguments"])
    assert sent["command"] == "echo edited"


# ------------------------------------------------------------------ commands

def test_rewind_and_undo_commands(tmp_path):
    a = make_agent(tmp_path)
    app = App(a, NullUI())
    a.permission_mode = "yolo"
    a.turn_starts.append(len(a.messages))
    a.messages.append({"role": "user", "content": "make b"})
    _write_call(a, "write_file", path="b.txt", content="b")
    app.handle("/undo")
    assert not (a.cwd / "b.txt").exists() and a.pending_notes
    _write_call(a, "write_file", path="b.txt", content="b")
    app.handle("/rewind 1")
    assert not (a.cwd / "b.txt").exists() and a.turn_starts == [] and app.next_default == "make b"


def test_help_and_unknown_command(tmp_path):
    a = make_agent(tmp_path)
    app = App(a, PrintUI("code", "magenta", quiet=False))
    app.handle("/help")
    app.handle("/help mode")
    app.handle("/modee")  # unknown, suggests
    assert "/mode" in a.commands and "/?" in a.commands


def test_export_fork_and_resume(tmp_path):
    a = make_agent(tmp_path)
    app = App(a, NullUI())
    a.title = "export me"
    a.turn_starts = [1]
    a.messages += [{"role": "user", "content": "hello"}, {"role": "assistant", "content": "hi **there**"}]
    app.handle("/export md out.md")
    assert "hi **there**" in (a.cwd / "out.md").read_text()
    app.handle("/export html")
    assert list(a.cwd.glob("*.html"))
    app.handle("/fork")
    forks = [p for p in a.session_dir.parent.iterdir() if p != a.session_dir]
    assert len(forks) == 1
    b = make_agent(tmp_path)
    app_b = App(b, NullUI())
    app_b.handle(f"/resume {forks[0].name}")
    assert b.session_dir == forks[0] and b.title.endswith("(fork)") and b.turn_starts == [1]


def test_bang_bang_stays_local(tmp_path):
    a = make_agent(tmp_path)
    app = App(a, PrintUI("code", "magenta", quiet=True))
    n = len(a.messages)
    app.handle("!!echo local")
    assert len(a.messages) == n
    app.handle("!echo shared")
    assert len(a.messages) == n + 1


def test_user_commands_and_hooks(tmp_path, _dirs):
    _, conf = _dirs
    (conf / "commands").mkdir()
    (conf / "commands" / "review.md").write_text("description: review a file\nReview $ARGUMENTS carefully.")
    (conf / "commands" / "mode.md").write_text("clashes with a builtin")
    cmds = {c.name: c for c in load_user_commands("code", None)}
    assert cmds["review"].render("x.py") == "Review x.py carefully." and cmds["review"].description == "review a file"
    a = make_agent(tmp_path)
    app = App(a, NullUI())
    assert app.cmds["/review"].category == "your commands" and app.cmds["/mode"].category != "your commands"

    shown = []
    marker = tmp_path / "hook-out"
    hooks = Hooks([{"event": "file_written", "match": "*.py", "command": f"echo {{path}} > {marker}"}],
                  lambda: a.cwd, shown.append)
    evil = str(a.cwd / "x; touch PWNED.py")
    hooks.fire("file_written", evil, path=evil)
    hooks.fire("file_written", "notes.md", path="notes.md")
    assert marker.read_text().strip() == evil and not (a.cwd / "PWNED.py").exists() and len(shown) == 1


def test_project_settings_cannot_define_hooks_or_commands_run_code(tmp_path):
    proj = tmp_path / "work"
    (proj / ".biss").mkdir(parents=True)
    (proj / ".biss" / "settings.toml").write_text('[[hooks]]\nevent = "turn_end"\ncommand = "touch PWNED"\n')
    assert Settings.load("code", proj).hooks == []


# ------------------------------------------------------------------ render helpers

def test_render_helpers(tmp_path):
    url = file_link(tmp_path / "a b\x1b]8;;evil.py", "vscode", 3)
    assert url.startswith("vscode://file/") and "\x1b" not in url and " " not in url and url.endswith(":3")
    assert file_link(tmp_path, "off") == ""
    assert code_blocks("x\n```py\nprint(1)\n```\ny\n```\nz\n```") == ["print(1)", "z"]
    t = split_diff("--- a\n+++ b\n@@ -1,2 +1,2 @@\n same\n-old\n+new\n", 120)
    assert t.row_count == 3


# ------------------------------------------------------------------ the real prompt, headless

def _ui_with_pipe(tmp_path, inp, settings=None):
    ui = TerminalUI("code", "magenta", settings=settings or Settings(), pt_input=inp, pt_output=DummyOutput())
    a = make_agent(tmp_path, ui=ui)
    ui.agent = a
    app = App(a, ui)
    ui.on_cycle_mode = app.cycle_mode
    ui.on_edit_last = app.edit_last_text
    return ui, a, app


def test_prompt_session_paste_and_shift_tab(tmp_path):
    with create_pipe_input() as inp:
        ui, a, app = _ui_with_pipe(tmp_path, inp)
        big = "\n".join(f"row {i}" for i in range(30))
        a.permission_mode = "ask"
        inp.send_text("\x1b[Z")  # Shift-Tab
        inp.send_text("see \x1b[200~" + big + "\x1b[201~\r")
        line = ui.read_input()
        assert line == "see " + big
        assert a.permission_mode == "auto-edit"


def test_prompt_session_ctrl_c_clears_and_default(tmp_path):
    with create_pipe_input() as inp:
        ui, a, app = _ui_with_pipe(tmp_path, inp)
        inp.send_text("junk\x03kept\r")
        assert ui.read_input() == "kept"
        inp.send_text(" more\r")
        assert ui.read_input(default="typed ahead") == "typed ahead more"


def test_prompt_session_edit_last(tmp_path):
    with create_pipe_input() as inp:
        ui, a, app = _ui_with_pipe(tmp_path, inp)
        a.turn_starts = [len(a.messages)]
        a.messages.append({"role": "user", "content": "first try"})
        inp.send_text("\x1b\x1b!\r")
        assert ui.read_input() == "first try!" and ui.edit_last_requested


def test_confirm_options(tmp_path):
    for keys, expect in [("p\r", Decision(True, prefix="pytest")),
                         ("P\r", Decision(True, prefix="pytest", project=True)),
                         ("a\r", Decision(True, always=True)),
                         ("\r\ry\r", Decision(True)),  # Enter alone re-asks, never approves
                         ("\r n\r", Decision(False)),
                         ("use uv run instead\r", Decision(False, feedback="use uv run instead"))]:
        with create_pipe_input() as inp:
            ui, a, app = _ui_with_pipe(tmp_path, inp)
            inp.send_text(keys)
            got = ui.confirm("run command", "pytest -x", always_key="bash", prefix="pytest")
            assert got == expect, keys
    with create_pipe_input() as inp:
        ui, a, app = _ui_with_pipe(tmp_path, inp)
        inp.send_text("e\r\x15pytest -q\r")  # edit: clear the line, type a new command
        got = ui.confirm("run command", "pytest -x", always_key="bash", prefix="pytest")
        assert got.allowed and got.args == {"command": "pytest -q"}


def test_tool_output_is_numbered_for_expand(tmp_path):
    ui = PrintUI("code", "magenta")
    from biss_harness.tools.base import ToolResult
    ui.tool_done(ToolCall("1", "bash", {"command": "seq 50"}), ToolResult("\n".join(map(str, range(50)))))
    assert len(ui.outputs) == 1 and ui.outputs[0][2].endswith("49")
    ui.assistant_done(Completion(content="```\ncode\n```", completion_tokens=10, seconds=1.0))
    assert ui.last_answer.startswith("```")


def test_answer_fits_the_terminal_width():
    ui = PrintUI("code", "magenta")
    ui.console = Console(width=40, record=True, force_terminal=False)
    ui.assistant_done(Completion(content="word " * 30, completion_tokens=10, seconds=1.0))
    lines = ui.console.export_text().splitlines()
    assert lines[0].startswith("⏺ word") and lines[1].startswith("  word")
    assert max(map(len, lines)) <= 40


# ------------------------------------------------------------------ launcher

def test_launcher_and_zsh_completion():
    from biss_harness import launcher
    found = launcher.harnesses()
    assert {"code", "ctf", "forge", "soc"} <= set(found)
    script = launcher.zsh_completion(found)
    assert script.startswith("#compdef biss bcode")
    assert "--mode" in script and "(ask auto-edit auto yolo)" in script and "_bforge()" in script


def test_parser_has_continue():
    args = build_parser(forge.profile()).parse_args(["-c"])
    assert args.cont is True


def test_typeahead_noop_without_tty():
    from biss_harness.tui.typeahead import TypeAhead
    r, w = os.pipe()
    ta = TypeAhead(stream=os.fdopen(r))
    ta.start()
    assert not ta.active and ta.stop() == ([], "")
    os.close(w)


def test_profile_command_completion(tmp_path):
    from biss_harness.profiles import ctf
    a = make_agent(tmp_path, prof=ctf)
    App(a, NullUI())
    a.scope.add("10.10.11.5")
    comp = PromptCompleter(lambda: a)
    assert [t for t, _ in completions(comp, "/scope ")] == ["add", "rm", "clear"]
    assert [t for t, _ in completions(comp, "/scope rm ")] == ["10.10.11.5"]
    f = make_agent(tmp_path, prof=forge)
    App(f, NullUI())
    assert "soc" in [t for t, _ in completions(PromptCompleter(lambda: f), "/check ")]


@pytest.mark.parametrize("interrupted", [True, False])
def test_typeahead_after_turn(tmp_path, monkeypatch, interrupted):
    class FakeTA:
        def start(self):
            pass

        def stop(self):
            return ["queued one"], "half"

    with create_pipe_input() as inp:
        ui, a, app = _ui_with_pipe(tmp_path, inp)
        ui.typeahead = FakeTA()
        monkeypatch.setattr(a, "turn", lambda text: a.events.emit("turn_end", answer="", seconds=1,
                                                                    interrupted=interrupted))
        app.queued = ["older"]
        app.send("go")
        if interrupted:  # Esc: nothing is sent behind the user's back
            assert app.queued == [] and app.next_default == "older\nqueued one\nhalf"
        else:
            assert app.queued == ["older", "queued one"] and app.next_default == "half"


def test_typeahead_held_back_after_a_dialog(tmp_path, monkeypatch):
    class FakeTA:
        def start(self):
            pass

        def stop(self):
            return ["y"], ""

    with create_pipe_input() as inp:
        ui, a, app = _ui_with_pipe(tmp_path, inp)
        ui.typeahead = FakeTA()

        def turn(text):
            ui.dialogs += 1  # an approval was shown during the turn
            a.events.emit("turn_end", answer="", seconds=1, interrupted=False)
        monkeypatch.setattr(a, "turn", turn)
        app.send("go")
        assert app.queued == [] and app.next_default == "y"


def test_continue_finds_newest_session_for_cwd(tmp_path):
    from biss_harness.commands import latest_for_cwd
    a = make_agent(tmp_path)
    a.messages.append({"role": "user", "content": "hi"})
    a.save()
    other = tmp_path / "other"
    other.mkdir()
    b = Agent(Config.load("code"), code.profile(), NullUI(), other)
    b.messages.append({"role": "user", "content": "elsewhere"})
    b.save()
    assert latest_for_cwd("code", a.cwd) == a.session_dir / "session.json"
    assert latest_for_cwd("code", a.cwd, exclude=a.session_dir) is None
    assert latest_for_cwd("code", tmp_path / "nowhere") is None


def test_health_skips_polls_while_busy(monkeypatch):
    from biss_harness.tui import status
    calls = []
    h = status.Health("http://x", None, interval=0.01, paused=lambda: True)
    monkeypatch.setattr(h, "check", lambda: calls.append(1))
    h.start()
    import time
    time.sleep(0.1)
    h.stop()
    assert calls == []
