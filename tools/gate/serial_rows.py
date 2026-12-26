#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Why a `par -s` row runs alone: tools/gate/serial_rows.tsv, one line for each function such a row calls.

Two reasons end where a gate has an output directory of its own, so tools/gate/gate_lanes.py puts those rows in the lanes:
  dir          it reads and writes the gate's build directory until its last boot ends;
  port <n>...  it binds these ports of the host, so the rows of one port share a lane.
Two do not, and those rows run after every lane has ended:
  clock        it is judged against time: a bound, a rate, or a peer that talks for a number of seconds;
  host         it takes the machine: its load, two QEMUs at once, or a board there is one of.

A machine the gate takes from mk/ (`make qemu`, or the command line it prints) is given a free ssh port: the one mk/ has
for it is the port of a machine a person runs.

  serial_rows.py          exit 1 on a function with no line, a line no `par -s` row uses, a port its line has wrong, or a
                          machine with no ssh port of its own
  serial_rows.py --list   how many calls each reason has
"""
import collections
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

TABLE = "tools/gate/serial_rows.tsv"
JOINS = ("dir", "port")
REASONS = JOINS + ("clock", "host")
CALL = re.compile(r"^(?!\s*#).*?\b(par|par_row)((?:\s+-(?:n\s+\d+|[a-z]))+)\s+(.*)$", re.M)
WORD = r"(?:\"(?:[^\"\\]|\\.)*\"|'[^']*'|[^\s;]+)"
FN = re.compile(r"^( *)([A-Za-z_]\w*)\(\) *\{(?:([^\n]*)\}$|(.*?)^\1\})", re.M | re.S)
MACHINE = re.compile(r"""(?:\[@\]\}"|REPO_ROOT"?) qemu\b|\bprint-(?:QEMU_SYSTEM_|X86_EFI_QEMU_ARGS)""")
ROW_PY = re.compile(r"\w+_row\.py")
Reason = collections.namedtuple("Reason", "kind ports why")


def parse(text):
    """({function: Reason}, [what is wrong with a line])."""
    out, errs = {}, []
    for n, line in enumerate(text.split("\n"), 1):
        if not line or line.startswith("#"):
            continue
        fields = line.split("\t")
        words = fields[1].split() if len(fields) == 3 else []
        if not words or words[0] not in REASONS or not fields[2].strip() \
                or (words[0] == "port") != bool(words[1:]) or not all(w.isdigit() for w in words[1:]):
            errs.append(f"{TABLE}:{n}: want <function> TAB <dir|port N...|clock|host> TAB <why>")
        elif fields[0] in out:
            errs.append(f"{TABLE}:{n}: a second line for {fields[0]}")
        else:
            out[fields[0]] = Reason(words[0], tuple(words[1:]), fields[2])
    return out, errs


def read(root=azos_tools.ROOT):
    """{function: Reason}; ValueError when the table is not one."""
    with open(os.path.join(root, TABLE), encoding="utf-8") as f:
        out, errs = parse(f.read())
    if errs:
        raise ValueError("\n".join(errs))
    return out


def calls(text):
    """{function: how many `par -s` calls of it the shell text has}."""
    out = collections.Counter()
    for m in CALL.finditer(re.sub(r"\\\n\s*", " ", text)):
        words = re.findall(WORD, m[3])
        if "-s" in m[2].split() and len(words) > (m[1] == "par"):
            out[words[m[1] == "par"]] += 1
    return out


def fixed_ports(text):
    """The machines `text` takes from mk/ and gives no ssh port."""
    lines = [line.strip() for line in re.sub(r"\\\n\s*", " ", text).split("\n")]
    machines = [line for line in lines if MACHINE.search(line) and not line.startswith("#")]
    if not machines:
        return ["no machine taken from mk/ was read: this lint read nothing"]
    return [f"no QEMU_SSH_PORT, so it takes the port of a machine a person runs: {line[:120]}"
            for line in machines if "QEMU_SSH_PORT=" not in line]


def problems(reasons, text):
    """What the table has wrong about the gate's shell `text`."""
    used, errs = calls(text), []
    if not used:
        errs.append("no `par -s` call was read: this lint read nothing")
    errs += [f"{f}: a `par -s` row calls it, and {TABLE} does not say why it runs alone" for f in sorted(set(used) - set(reasons))]
    errs += [f"{f}: {TABLE} has a line for it, and no `par -s` row calls it" for f in sorted(set(reasons) - set(used))]
    # Without the sections' first lines, the functions written in a section are read like any other.
    code = re.sub(r"(?m)^(?: *#.*|gate_rows_\w+\(\) *\{)$", "", text)
    bodies = collections.defaultdict(str)
    for m in FN.finditer(code):
        bodies[m[2]] += m[3] or m[4] or ""
    for fn, r in sorted(reasons.items()):
        for port in r.ports:
            binds = {f for f, body in bodies.items() if re.search(rf"\b{port}\b", body)}
            if fn not in binds:
                errs.append(f"{fn}: {TABLE} says it binds port {port}, and it does not name it")
            errs += [f"{f}: it names port {port} of {fn}, and {TABLE} does not say so"
                     for f in sorted(binds - {fn}) if port not in (reasons[f].ports if f in reasons else ())]
    return errs


def sources(root=azos_tools.ROOT):
    """(the shell the gate is made of, the Python of its rows)."""
    def text(paths):
        out = ""
        for p in paths:
            with open(os.path.join(root, p), encoding="utf-8") as f:
                out += f.read() + "\n"
        return out
    shell = [azos_tools.GATE_TEMPLATE, *azos_tools.gate_pieces(root), *azos_tools.gate_sources(root)[1:]]
    return text(shell), text(sorted("tools/gate/" + f for f in os.listdir(os.path.join(root, "tools/gate")) if ROW_PY.fullmatch(f)))


def main(argv):
    if argv not in ([], ["--list"]):
        print(__doc__)
        return 2
    shell, python = sources()
    try:
        reasons = read()
    except ValueError as e:
        print(e)
        return 1
    errs = problems(reasons, shell) + fixed_ports(shell + python)
    count = collections.Counter()
    for fn, n in calls(shell).items():
        if fn in reasons:
            count[reasons[fn].kind] += n
    if errs:
        print("\n".join("serial rows: " + e for e in errs))
        return 1
    print("serial rows: " + (", ".join(f"{count[k]} {k}" for k in REASONS) + " calls" if argv else f"{len(reasons)} functions, ok"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
