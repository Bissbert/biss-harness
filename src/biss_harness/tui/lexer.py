"""Input highlighting: a known /command, an unknown one, @mentions, !shell and paste markers."""

from __future__ import annotations

import re

from prompt_toolkit.lexers import Lexer

from .paste import PASTE_RE

_TOKEN = re.compile(r"(?<!\S)@\S+|" + PASTE_RE.pattern)


class InputLexer(Lexer):
    def __init__(self, commands_getter, styles: dict[str, str]):
        self.commands_getter = commands_getter
        self.styles = styles  # command, bad, mention, shell, paste

    def lex_document(self, document):
        lines = document.lines
        cmds = self.commands_getter() or {}
        st = self.styles

        def line_tokens(i: int):
            line = lines[i]
            out: list[tuple[str, str]] = []
            pos = 0
            if i == 0 and line.startswith("/"):
                name = line.split(" ", 1)[0]
                out.append((st["command"] if name in cmds else st["bad"], name))
                pos = len(name)
            elif i == 0 and line.startswith("!"):
                return [(st["shell"], line)]
            for m in _TOKEN.finditer(line, pos):
                if m.start() > pos:
                    out.append(("", line[pos:m.start()]))
                tok = m.group(0)
                out.append((st["mention"] if tok.startswith("@") else st["paste"], tok))
                pos = m.end()
            if pos < len(line):
                out.append(("", line[pos:]))
            return out

        return line_tokens
