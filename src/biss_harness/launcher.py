"""`biss`: one entry point for every installed harness.

    biss                 pick a harness
    biss code [args]     same as `bcode [args]`
    biss list            list harnesses
    biss completions zsh print a zsh completion script for biss and every b<name> command

Harnesses register under the entry-point group "biss_harness.harnesses" (name -> module:profile),
so a harness in another package shows up here once it is installed.
"""

from __future__ import annotations

import sys
from importlib.metadata import entry_points
from typing import Callable

from .profile import Profile

GROUP = "biss_harness.harnesses"
BUILTIN = {"code": "biss_harness.profiles.code:profile", "ctf": "biss_harness.profiles.ctf:profile",
           "forge": "biss_harness.profiles.forge:profile", "soc": "biss_harness.profiles.soc:profile"}


def _load(target: str) -> Callable[[], Profile]:
    mod, _, attr = target.partition(":")
    module = __import__(mod, fromlist=[attr])
    return getattr(module, attr)


def harnesses() -> dict[str, Callable[[], Profile]]:
    found: dict[str, Callable[[], Profile]] = {}
    for ep in entry_points(group=GROUP):
        try:
            found[ep.name] = ep.load()
        except Exception as exc:  # a broken plug-in must not break the others
            print(f"biss: cannot load harness {ep.name}: {exc}", file=sys.stderr)
    for name, target in BUILTIN.items():
        if name not in found:
            found[name] = _load(target)
    return dict(sorted(found.items()))


def _pick(found: dict[str, Callable[[], Profile]]) -> str | None:
    names = list(found)
    for n, name in enumerate(names, 1):
        prof = found[name]()
        print(f"  {n}  b{name:<8} {prof.title}")
    try:
        ans = input("harness (number or name): ").strip()
    except (EOFError, KeyboardInterrupt):
        return None
    if ans.isdigit() and 1 <= int(ans) <= len(names):
        return names[int(ans) - 1]
    return ans.removeprefix("b") if ans.removeprefix("b") in found else None


def zsh_completion(found: dict[str, Callable[[], Profile]]) -> str:
    from .app import build_parser

    out = ["#compdef biss " + " ".join(f"b{n}" for n in found), ""]
    for name, factory in found.items():
        ap = build_parser(factory())
        specs = []
        for act in ap._actions:
            if not act.option_strings or act.dest == "help":
                continue
            helptext = (act.help or "").replace("'", "").replace("[", "(").replace("]", ")").replace(":", " ")
            value = ""
            if act.nargs != 0:
                value = f":{act.dest}:({' '.join(act.choices)})" if act.choices else \
                    (":dir:_files -/" if act.dest == "cwd" else f":{act.dest}:")
            opts = act.option_strings
            if len(opts) > 1:
                excl = " ".join(opts)
                specs.append(f"'({excl})'{{{','.join(opts)}}}'[{helptext}]{value}'")
            else:
                specs.append(f"'{opts[0]}[{helptext}]{value}'")
        specs.append("'*:prompt:'")
        out.append(f"_b{name}() {{\n  _arguments -s \\\n    " + " \\\n    ".join(specs) + "\n}")
        out.append("")
    names = " ".join(f"'{n}:{found[n]().title.replace(chr(39), '')}'" for n in found)
    out.append("_biss() {\n  if (( CURRENT == 2 )); then\n    local -a h=(" + names + " 'list:list harnesses' "
               "'completions:shell completion script')\n    _describe harness h\n  else\n    local cmd=$words[2]\n"
               "    shift words; (( CURRENT-- ))\n    (( $+functions[_b$cmd] )) && _b$cmd\n  fi\n}")
    out.append("")
    out.append('case "$service" in\n  biss) _biss "$@" ;;\n' +
               "".join(f"  b{n}) _b{n} \"$@\" ;;\n" for n in found) + "esac")
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> None:
    argv = list(sys.argv[1:] if argv is None else argv)
    found = harnesses()
    if argv[:1] == ["list"]:
        for name, factory in found.items():
            print(f"b{name:<8} {factory().title}")
        return
    if argv[:1] == ["completions"]:
        shell = argv[1] if len(argv) > 1 else "zsh"
        if shell != "zsh":
            sys.exit("biss: only zsh completions are generated for now")
        sys.stdout.write(zsh_completion(found))
        return
    if argv[:1] in (["-h"], ["--help"]):
        print(__doc__)
        return
    name = argv.pop(0).removeprefix("b") if argv else _pick(found)
    if not name or name not in found:
        sys.exit(f"biss: no harness {name!r}; have: {', '.join(found)}")
    from .app import run

    run(found[name], argv)


if __name__ == "__main__":
    main()
