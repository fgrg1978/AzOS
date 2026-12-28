#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""A gate row reads no variable that only another row section sets.

A section `gate_rows_x() { ... }` of tools/gate/rows/*.sh (and the drop-ins rows/<area>.d/*.sh) runs
only when its slot does: a rows run, a tier or an ISA filter skips sections. A variable a section
reads must be set by the section itself (any form: plain, `local`, a command's prefix, `for`, `read`)
or outside every section (the engine tools/gate/ci/ci_check.sh.in, tools/gate/ci/*.sh, the helper
pieces tools/gate/ci/area/*.sh). When the only place that sets it is
another section, a run without that section reads it empty: the row checks nothing, or boots the
wrong kernel under its label. Initialize shared values outside the row sections.

  row_vars_lint.py            every section of the gate
"""
import argparse
import glob
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).absolute().parent.parent / "lib"))
sys.path.insert(0, str(Path(__file__).absolute().parent))
import azos_tools  # noqa: E402
import row_args  # noqa: E402

SECTION = re.compile(r"^(gate_rows_[a-z0-9_]+)\(\) \{\n(.*?)^\} # gate rows$", re.M | re.S)
OUTSIDE = ("tools/gate/ci/*.sh", "tools/gate/ci/*.in", azos_tools.GATE_PIECES_GLOB)
NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
TARGET = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)(?:\[[^\]]*\])?(?:\+?=|$)", re.S)
READ = re.compile(r"(?<!\\)\$(?:\{[#!]?)?([A-Za-z_][A-Za-z0-9_]*)")
DEFAULT_SET = re.compile(r"(?<!\\)\$\{([A-Za-z_][A-Za-z0-9_]*):?=")
DECLARES = {"local": "local", "declare": "local", "typeset": "local", "export": "global", "readonly": "global"}
# Options of read and mapfile that take a value: the word after them names no variable.
VALUED = {"read": "dinNptu", "mapfile": "dnOsuCc", "readarray": "dnOsuCc"}


class Scan:
    """What one shell text reads and sets: reads {name}, sets {name: 'global'|'local'}. A name the text makes `local`
    anywhere is its own everywhere in it: a plain assignment elsewhere is taken for one to that local, by a caller's
    dynamic scope."""

    def __init__(self, text):
        lexer = row_args.Lexer(text)
        kept, last = [], 0
        for a, b in sorted(lexer.cut):
            if a >= last:
                kept.append(text[last:a])
                last = b
        code = " ".join(kept + [text[last:]])
        self.reads = set(READ.findall(code))
        self.kinds = {"local": set(), "global": set(), "prefix": set()}
        self.kinds["global"].update(DEFAULT_SET.findall(code))
        for _, words in lexer.commands:
            self.command(words)
        self.sets = {n: "local" for n in self.kinds["prefix"]}
        self.sets.update((n, "global") for n in self.kinds["global"])
        self.sets.update((n, "local") for n in self.kinds["local"])

    def command(self, words):
        i = 0
        while i < len(words) and row_args.ASSIGN.match(words[i]):
            i += 1
        names = [TARGET.match(w)[1] for w in words[:i]]
        if i == len(words):
            self.kinds["global"].update(names)
            return
        self.kinds["prefix"].update(names)
        verb, args = words[i], words[i + 1:]
        if verb in DECLARES:
            kind = "global" if DECLARES[verb] == "global" or any(re.fullmatch(r"-\w*g\w*", a) for a in args) else "local"
            self.kinds[kind].update(m[1] for m in map(TARGET.match, args) if m)
        elif verb in VALUED:
            skip = False
            for a in args:
                if skip:
                    skip = False
                elif a.startswith("-"):
                    skip = a[-1] in VALUED[verb]
                elif NAME.fullmatch(a):
                    self.kinds["global"].add(a)
        elif verb in ("for", "select") and args and NAME.fullmatch(args[0]):
            self.kinds["global"].add(args[0])
        elif verb == "printf" and len(args) > 1 and args[0] == "-v":
            self.kinds["global"].add(args[1])


def sections(text):
    """[(name, body)] of the row sections of one rows file, and the text outside them."""
    found = [(m.group(1), m.group(2), m.span()) for m in SECTION.finditer(text)]
    outside, last = [], 0
    for _, _, (a, b) in found:
        outside.append(text[last:a])
        last = b
    outside.append(text[last:])
    return [(n, body) for n, body, _ in found], "\n".join(outside)


def problems(root):
    root = Path(root)
    outside_sets, rows = set(), []
    for path in (p for p in azos_tools.gate_sources(root) if p != azos_tools.GATE_MAIN):
        secs, rest = sections((root / path).read_text(encoding="utf-8"))
        outside_sets.update(Scan(rest).kinds["global"])
        rows += [(path, name, Scan(body)) for name, body in secs]
    for pattern in OUTSIDE:
        for p in sorted(glob.glob(str(root / pattern))):
            outside_sets.update(Scan(Path(p).read_text(encoding="utf-8")).kinds["global"])
    setters = {}
    for path, name, s in rows:
        for v, kind in s.sets.items():
            if kind == "global":
                setters.setdefault(v, []).append(name)
    out = []
    for path, name, s in rows:
        for v in sorted(s.reads - set(s.sets) - outside_sets):
            others = [g for g in setters.get(v, []) if g != name]
            if others:
                out.append(f"{path}: {name} reads ${v}, set only by {', '.join(sorted(set(others)))}: "
                           "a run without that section reads it empty")
    return out


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.parse_args(argv)
    found = problems(azos_tools.ROOT)
    for problem in found:
        print(problem)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
