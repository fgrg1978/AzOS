# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The reopenings of frozen ABI surfaces, tools/lint/abi_thaws.tsv: abi_snapshot.py asks here whether a surface its base
froze may be open in the tree.

A line opens one surface, frozen at exactly `from`, to exactly `to`, and only in the change that adds the line: once the
base has it, it is a record and opens nothing. A line that opens nothing when it is added, a second line for the same
surface and version, a malformed one and a recorded one that is gone or edited are errors.
"""
import datetime
import re

TSV = "tools/lint/abi_thaws.tsv"
DECIDED_BY = "owner"
COLUMNS = ("surface", "from", "to", "date", "decided by", "reason")
VERSION = re.compile(r"(0|[1-9]\d*)\.(0|[1-9]\d*)")


def version(text):
    m = VERSION.fullmatch(text)
    return (int(m.group(1)), int(m.group(2))) if m else None


def calendar_day(text):
    try:
        return datetime.date.fromisoformat(text).isoformat() == text
    except ValueError:
        return False


def malformed(cells):
    """What is wrong with the cells of one line, or None."""
    if len(cells) != len(COLUMNS):
        return f"{len(cells)} columns, not {len(COLUMNS)} ({', '.join(COLUMNS)})"
    surf, old, new, date, by, reason = cells
    if not re.fullmatch(r"[a-z]\w*", surf, re.ASCII):
        return f"{surf!r} is not the name of one surface"
    if version(old) is None or version(new) is None:
        return f"{old!r} -> {new!r} is not two exact versions"
    if version(new) <= version(old):
        return f"{new} does not follow {old}"
    if not calendar_day(date):
        return f"{date!r} is not a date (YYYY-MM-DD)"
    if by != DECIDED_BY:
        return f"decided by {by!r}, and only the {DECIDED_BY} reopens a surface"
    return None if reason.strip() else "no reason"


def read(text):
    """(lines, fails) of a table: the well-formed lines as tuples of cells."""
    lines, fails, seen = [], [], set()
    for raw in (text or "").splitlines():
        if not raw or raw.startswith("#"):
            continue
        cells = tuple(raw.split("\t"))
        why = malformed(cells)
        if why is None and cells[:2] in seen:
            why = f"a second line for {cells[0]} {cells[1]}"
        if why:
            fails.append(f"{TSV}: {why}: {raw!r}")
            continue
        seen.add(cells[:2])
        lines.append(cells)
    return lines, fails


def judge(base, text, open_now):
    """(opened, fails): the surfaces the lines `text` adds to those of `base` open. `open_now` is {surface: (from, to)} of
    the surfaces the base froze and the tree holds provisional, each version a (major, minor) or None."""
    lines, fails = read(text)
    recorded = read(base)[0]
    fails += [f"{TSV}: the recorded line of {c[0]} {c[1]} is gone or changed" for c in recorded if c not in lines]
    opened = set()
    for c in lines:
        if c in recorded:
            continue
        if open_now.get(c[0]) == (version(c[1]), version(c[2])):
            opened.add(c[0])
        else:
            fails.append(f"{TSV}: the line of {c[0]} {c[1]} -> {c[2]} opens nothing")
    return opened, fails


def canary(against_base):
    """The rule through `against_base` of abi_snapshot.py, on a base that froze `rpc` 2.2 and `ipc_msg` 1.3."""
    fails = []
    lint = "FROZEN = ('rpc', 'ipc_msg')\n"

    def table(minor):
        return (f"rpc\t@status\tfrozen\nrpc\tconst VERSION\tu8=2\nrpc\tconst VERSION_MINOR\tu8={minor}\nrpc\tbody put_desc\ta\n"
                "ipc_msg\t@status\tfrozen\nipc_msg\tconst MSG_MAJOR\tu8=1\nipc_msg\tconst MSG_MINOR\tu8=3\n")

    def tree(minor):
        return {"rpc": {"const VERSION": "u8=2", "const VERSION_MINOR": f"u8={minor}", "body put_desc": "b"},
                "ipc_msg": {"const MSG_MAJOR": "u8=1", "const MSG_MINOR": "u8=3"}}

    def line(surf="rpc", old="2.2", new="2.3", date="2026-12-23", by=DECIDED_BY, reason="why"):
        return "\t".join((surf, old, new, date, by, reason)) + "\n"

    def run(text, base="", at=2, to=3, status="provisional", frozen=("ipc_msg",), new=None):
        return against_base(table(at), lint, new or tree(to), {"ipc_msg": "frozen", "rpc": status}, {}, (base, text), frozen)

    if run(line()):
        fails.append(f"a surface with its own line is refused: {run(line())}")
    refrozen = {"status": "frozen", "frozen": ("ipc_msg", "rpc")}
    msg_changed = {**tree(3), "ipc_msg": {"const MSG_MAJOR": "u8=1", "const MSG_MINOR": "u8=4"}}
    del msg_changed["ipc_msg"]["const MSG_MAJOR"]
    was, gone = "rpc was frozen and is not any more", "is gone or changed"
    for what, want, got in (
            ("a thaw with no line", was, run("")),
            ("a thaw with a line for another surface", was, run(line("ipc_msg", "1.3", "1.4"))),
            ("a line for another surface", "opens nothing", run(line() + line("ipc_msg", "1.3", "1.4"))),
            ("a thaw with a line for another frozen version", was, run(line(old="2.1"))),
            ("a thaw with a line to another version", was, run(line(new="2.4"))),
            ("a line that served, used for a second thaw", was, run(line(), base=line())),
            ("a line that served, used at the next frozen version", was, run(line(), base=line(), at=3, to=4)),
            ("a line written twice", "a second line", run(line() + line())),
            ("a second line for a version already opened", "a second line", run(line() + line(new="2.4", reason="again"), base=line())),
            ("a line for a surface that stays frozen", "opens nothing", run(line(), **refrozen)),
            ("a surface open in the table and frozen in the lint", was, run(line(), frozen=("ipc_msg", "rpc"))),
            ("a surface set to report", was, run(line(), status="report")),
            ("a wildcard surface", "not the name of one surface", run(line("*"))),
            ("a wildcard version", "not two exact versions", run(line(old="2.*"))),
            ("a wildcard target", "not two exact versions", run(line(new="*"))),
            ("a version that does not rise", "does not follow", run(line(new="2.2"))),
            ("a line with no date", "is not a date", run(line(date="2026-13-01"))),
            ("a line of another decision", "only the owner", run(line(by="maintainer"))),
            ("a line with no reason", "no reason", run(line(reason=" "))),
            ("a short line", "columns", run("rpc\t2.2\t2.3\n")),
            ("a recorded line dropped", gone, run("", base=line(), **refrozen)),
            ("a recorded line edited", gone, run(line(reason="other"), base=line(), **refrozen)),
            ("another frozen surface changed beside the thaw", "ipc_msg: ", run(line(), new=msg_changed))):
        if not any(want in f for f in got):
            fails.append(f"canary: {what} passed: {got}")
    return fails
