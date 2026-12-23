#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Every table indexed by the task slot says what an exec does to its entry.

An exec by a thread that is not the leader (`scheduler::exec`) ends the thread, and the leader runs the new image in its
own slot. What the kernel keeps in the leader's slot either stands for the image, or is replaced by the thread's, or ends
with the old image. tools/lint/areas/sched/slot_tables.tsv decides it for each table, one row each:

    FILE  TABLE  AT_EXEC  BY  WHY

  * AT_EXEC is `carried` (the thread's entry comes to the leader's slot), `cleared` (an exec ends it) or `stays`;
  * BY is `FILE::function` that carries or clears it: its code, or that of a function of the same file it calls, names
    the table, and something else calls it. `-` for `stays`, whose WHY says why the leader's entry is right as it is.

A table is a static or a struct field whose type names `MAX_TASKS`, or a constant of its file made from it, in the
kernel's crates; and each field of the two per-slot records, `Task` and `SchedContext`. A new one with no row fails,
as does a row whose table is gone. What this cannot see: a slot number kept as a value inside another table.

    python3 tools/lint/slot_tables_lint.py              lint the tree
    python3 tools/lint/slot_tables_lint.py --list       the tables it finds, FILE TAB TABLE
    python3 tools/lint/slot_tables_lint.py --self-test  the canary: each defect in a fixture must turn it red
"""

import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
from task_place_lint import strip  # noqa: E402

ROOT = os.path.realpath(azos_tools.ROOT)
TABLE = "tools/lint/areas/sched/slot_tables.tsv"
ROOTS = ("crates/core", "crates/domains", "crates/drivers", "crates/fs", "crates/net", "arch", "kernel/src")
RECORDS = {"Task": "crates/core/sched/src/task.rs", "SchedContext": "crates/core/sched-core/src/sc.rs"}
TEST_CODE = re.compile(r"(^|/)(tests?|ktests?|smokes|benches)(/|\.rs$)|_(tests?|ktests?|smoke)\.rs$|/ktest[^/]*\.rs$")
CONST = re.compile(r"\bconst\s+([A-Z][A-Z0-9_]*)\s*:\s*usize\s*=\s*([^;]*);")
STATIC = re.compile(r"\bstatic\s+(?:mut\s+)?([A-Z][A-Z0-9_]*)\s*:")
STRUCT = re.compile(r"\bstruct\s+([A-Z]\w*)[^;{(]*\{")
FATES = ("carried", "cleared", "stays")


def body_at(text, brace):
    depth = 0
    for i in range(brace, len(text)):
        depth += {"{": 1, "}": -1}.get(text[i], 0)
        if depth == 0:
            return text[brace + 1:i]
    return text[brace + 1:]


def type_at(text, start):
    """The type that starts at `start`: up to the `=` or `;` outside brackets."""
    depth = 0
    for i in range(start, len(text)):
        c = text[i]
        if depth == 0 and c in "=;":
            return text[start:i]
        depth += {"[": 1, "(": 1, "{": 1, "]": -1, ")": -1, "}": -1}.get(c, 0)
    return text[start:]


def fields(body):
    """(name, type) of a struct body: split at the commas outside brackets."""
    depth, start, parts = 0, 0, []
    for i, c in enumerate(body):
        depth += {"[": 1, "(": 1, "{": 1, "<": 1, "]": -1, ")": -1, "}": -1, ">": -1 if body[i - 1] != "-" else 0}.get(c, 0)
        if c == "," and depth == 0:
            parts.append(body[start:i])
            start = i + 1
    for p in parts + [body[start:]]:
        m = re.search(r"(?:^|[\]\s])(?:pub(?:\([a-z]+\))?\s+)?([a-z_]\w*)\s*:(?!:)\s*(.*)$", re.sub(r"#\[[^\]]*\]", " ", p), re.S)
        if m:
            yield m.group(1), m.group(2)


def tables_of(rel, text):
    names = {"MAX_TASKS"}
    while True:
        more = {n for n, e in CONST.findall(text) if n not in names and names & set(re.findall(r"\w+", e))}
        if not more:
            break
        names |= more
    sized = lambda ty: bool(names & set(re.findall(r"\w+", ty)))  # noqa: E731
    found = [m.group(1) for m in STATIC.finditer(text) if sized(type_at(text, m.end()))]
    for m in STRUCT.finditer(text):
        whole = RECORDS.get(m.group(1)) == rel
        found += ["%s::%s" % (m.group(1), f) for f, ty in fields(body_at(text, m.end() - 1)) if whole or sized(ty)]
    return found


def sources(root):
    for top in ROOTS:
        for d, dirs, files in os.walk(os.path.join(root, top)):
            dirs[:] = sorted(x for x in dirs if x != "target")
            for f in sorted(files):
                rel = os.path.relpath(os.path.join(d, f), root)
                if f.endswith(".rs") and not TEST_CODE.search(rel):
                    with open(os.path.join(root, rel), encoding="utf-8") as fh:
                        yield rel, strip(fh.read())


def function_body(text, name):
    m = re.search(r"\bfn\s+%s\b" % re.escape(name), text)
    return body_at(text, text.index("{", m.end())) if m else None


def reach(text, name, depth=2):
    """The body of `name` with those of the functions of its file it calls, `depth` calls deep."""
    body = function_body(text, name)
    if body is None or depth == 0:
        return body
    called = set(re.findall(r"\b([a-z_]\w*)\s*\(", body)) - {name}
    return "\n".join([body] + [reach(text, c, depth - 1) or "" for c in sorted(called)])


def lint(root):
    code = dict(sources(root))
    found = {(rel, t) for rel, text in code.items() if "MAX_TASKS" in text or rel in RECORDS.values() for t in tables_of(rel, text)}
    out, rows = [], set()
    try:
        with open(os.path.join(root, TABLE), encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return ["%s is missing" % TABLE]
    for no, line in enumerate(lines, 1):
        if not line or line.startswith("#"):
            continue
        at = "%s:%d: " % (TABLE, no)
        cells = line.split("\t")
        if len(cells) != 5 or not all(cells):
            out.append(at + "a row is FILE TAB TABLE TAB AT_EXEC TAB BY TAB WHY")
            continue
        rel, table, fate, by, _why = cells
        if (rel, table) in rows:
            out.append(at + "%s of %s has two rows" % (table, rel))
        rows.add((rel, table))
        if (rel, table) not in found:
            out.append(at + "%s has no per-slot table %s: drop the row" % (rel, table))
        if fate not in FATES:
            out.append(at + "`%s` is not one of %s" % (fate, ", ".join(FATES)))
        elif (fate == "stays") != (by == "-"):
            out.append(at + "`stays` names no function, `carried` and `cleared` name the one that does it")
        elif fate != "stays":
            path, _, fn = by.rpartition("::")
            body = reach(code.get(path, ""), fn)
            word = table.rpartition("::")[2]
            if body is None:
                out.append(at + "%s has no function %s" % (path or "(no file)", fn))
            elif not re.search(r"\b%s\b" % word, body):
                out.append(at + "%s does not name %s" % (by, word))
            elif not any(re.search(r"(?<!fn )\b%s\b" % re.escape(fn), t) for t in code.values()):
                out.append(at + "nothing calls %s" % by)
    for rel, table in sorted(found - rows):
        out.append("%s: %s is indexed by the task slot: say in %s what an exec by a thread does "
                   "to the leader's entry (carried from the thread, cleared, stays)" % (rel, table, TABLE))
    return out


def self_test():
    ok = True
    src = "crates/core/x/src/a.rs"
    good = {
        src: "const N: usize = if ON { MAX_TASKS } else { 0 };\n"
             "static OWNER: [AtomicU32; N] = [Z; N];\nstatic PLAIN: [u8; 4] = [0; 4];\n"
             "struct Names { group: [AtomicU32; N], other: u32 }\n"
             "fn carry(a: usize, b: usize) { let _ = OWNER[a].swap(OWNER[b].load()); }\nfn exec() { carry(1, 2) }\n",
        TABLE: "%s\tOWNER\tcarried\t%s::carry\tthe process's\n%s\tNames::group\tstays\t-\tthe slot's\n" % (src, src, src),
    }

    def case(label, change, needle):
        nonlocal ok
        with tempfile.TemporaryDirectory() as root:
            for rel, text in {**good, **change}.items():
                p = os.path.join(root, rel)
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write(text)
            got = lint(root)
        fine = not got if needle is None else any(needle in g for g in got)
        print("  %-46s %s" % (label, "ok" if fine else "FAIL"))
        if not fine:
            ok = False
            print("      " + "; ".join(got[:3] or ["(no findings)"]))

    case("every table has its row", {}, None)
    case("a new static", {src: good[src] + "static mut LATE: [u8; MAX_TASKS] = [0; MAX_TASKS];\n"}, "LATE is indexed by the task slot")
    case("a new static over two lines", {src: good[src] + "static LATE: [u8; crate::MAX_TASKS] =\n    [0; 1];\n"}, "LATE is indexed")
    case("a new static after one with no value",
         {src: good[src] + "ro_hook! { static HOOK: fn(u32); }\nstatic LATE: [u8; MAX_TASKS] = [0; 1];\n"}, "LATE is indexed")
    case("a new field of a sized struct", {src: good[src].replace("other: u32", "late: [u8; N]")}, "Names::late is indexed")
    case("a new field of Task",
         {"crates/core/sched/src/task.rs": "#[repr(C)]\npub struct Task {\n    #[cfg(feature = \"x\")]\n    pub late: u32,\n}\n"},
         "Task::late is indexed")
    case("a comment and a test are no table",
         {src: good[src] + "// static OLD: [u8; MAX_TASKS] = 0;\n", "crates/core/x/src/ktests/b.rs": "static T: [u8; MAX_TASKS] = 0;\n"}, None)
    case("a row whose table is gone", {TABLE: good[TABLE] + "%s\tGONE\tstays\t-\twhy\n" % src}, "no per-slot table GONE")
    case("a mover that does not name the table",
         {src: good[src].replace("let _ = OWNER[a].swap(OWNER[b].load());", "")}, "does not name OWNER")
    case("a mover nothing calls", {src: good[src].replace("fn exec() { carry(1, 2) }", "")}, "nothing calls")
    case("a mover that is gone", {src: good[src].replace("fn carry", "fn renamed")}, "has no function carry")
    case("carried with no function", {TABLE: good[TABLE].replace("%s::carry" % src, "-")}, "`stays` names no function")
    case("an unknown fate", {TABLE: good[TABLE].replace("stays", "maybe")}, "`maybe` is not one of")
    case("a row with no reason", {TABLE: good[TABLE].replace("the slot's", "")}, "a row is FILE TAB")
    case("no table at all", {TABLE: ""}, "OWNER is indexed")
    return ok


def main():
    argv = sys.argv[1:]
    if argv == ["--self-test"]:
        sys.exit(0 if self_test() else 1)
    if argv == ["--list"]:
        for rel, text in sources(ROOT):
            if "MAX_TASKS" in text or rel in RECORDS.values():
                for t in tables_of(rel, text):
                    print("%s\t%s" % (rel, t))
        return
    if argv:
        print(__doc__)
        sys.exit(2)
    findings = lint(ROOT)
    for f in findings:
        print(f)
    sys.exit(1 if findings else 0)


if __name__ == "__main__":
    main()
