#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Lint: the Domain of a TID is `azos_sched::domain_of_tid` (or `tid_domain`), which reads it and then confirms whose slot it was.

`task_domain(idx)` answers for whoever holds the slot at that moment. A slot found by TID can be another task's by the time of
the read, so the pair opens, bills or judges another program. Outside the scheduler a slot's Domain is read only in the files
of SLOTS, each with why its slot is its own task's; the pair in one statement is refused in every file but those of PAIRS.

  python3 tools/lint/tid_domain_lint.py               check
  python3 tools/lint/tid_domain_lint.py --self-test   the lint's own canaries
"""
import glob
import os
import re
import sys

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../.."))
SCHED = "crates/core/sched/src/"
# File: how many reads of a slot's Domain, and why each is sound.
SLOTS = {
    "crates/core/caps/src/cap_store.rs": (2, "the running task's own slot"),
    "crates/core/syscall/src/vdso_notify.rs": (1, "the running task's own slot"),
    "kernel/src/boot/rt/mod.rs": (1, "the running task's own slot"),
    "kernel/src/trap/kernel.rs": (3, "the running task's own slot"),
    "kernel/src/boot/energy.rs": (1, "a count over every slot"),
    "kernel/src/smokes/image_rest.rs": (1, "a report over every slot"),
    "kernel/src/tasks/reclaim.rs": (3, "a walk that starts from the slot"),
    "kernel/src/drv_supervisor.rs": (1, "PAIRS"),
}
PAIRS = {
    "crates/core/sched/src/scheduler/lifecycle.rs": "the creator's, which waits for the creation",
    "kernel/src/drv_supervisor.rs": "in the exit of that task, which has its slot until the hook returns",
}
READ = re.compile(r"::\s*task_domain\b")
IMPORT = re.compile(r"\buse\s+azos_sched\b[^;]*\btask_domain\b")
PAIR = re.compile(r"\bidx_for_tid\s*\([^;{}]*\btask_domain\b|\btask_domain\s*\([^;{}]*\bidx_for_tid\b")


def strip(src):
    src = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), src, flags=re.S)
    return re.sub(r"//[^\n]*", "", src)


def findings(path, src, slots=SLOTS, pairs=PAIRS):
    code = strip(src)
    at = lambda m: f"{path}:{code.count(chr(10), 0, m.start()) + 1}"
    out = []
    if path not in pairs:
        out += [f"{at(m)}: a TID's slot is read for its Domain unconfirmed: azos_sched::domain_of_tid(tid)" for m in PAIR.finditer(code)]
    elif not PAIR.search(code):
        out.append(f"{path}: reads no such pair any more: take its row out of PAIRS")
    if path.startswith(SCHED):
        return out
    reads = [m for rx in (READ, IMPORT) for m in rx.finditer(code)]
    want = slots.get(path, (0, ""))[0]
    if len(reads) > want:
        out += [f"{at(m)}: reads the Domain of a slot ({len(reads)} in the file, {want} listed): azos_sched::domain_of_tid(tid)" for m in reads]
    elif len(reads) < want:
        out.append(f"{path}: {len(reads)} reads of a slot's Domain, {want} listed in SLOTS: lower the row")
    return out


def is_test(rel):
    return "/tests/" in rel or rel.endswith("/tests.rs")


def check():
    errs, seen = [], set()
    for top in ("crates", "arch", "kernel/src"):
        for path in sorted(glob.glob(os.path.join(ROOT, top, "**/*.rs"), recursive=True)):
            rel = os.path.relpath(path, ROOT)
            if is_test(rel):
                continue
            seen.add(rel)
            with open(path) as f:
                errs += findings(rel, f.read())
    return errs + [f"{p}: listed, and no such file" for p in sorted({*SLOTS, *PAIRS} - seen)]


def self_test():
    say = lambda src, path="x.rs", **k: findings(path, src, **k)
    old = "let k = azos_sched::idx_for_tid(tid)\n    .map_or(NONE, azos_sched::task_domain);"
    assert say(old) != [], "the pair is found across a line break"
    assert say(old, SCHED + "x.rs") != [], "and in the scheduler"
    assert say("let k = task_domain(idx_for_tid(tid)?);", SCHED + "x.rs") != [], "and inside out"
    assert say("let i = azos_sched::idx_for_tid(tid)?; let k = azos_sched::task_domain(i);") != [], "two statements are a read of a slot"
    assert say("use azos_sched::{idx_for_tid, task_domain};") != [], "an import is one too"
    own = "let k = azos_sched::task_domain(me);"
    assert say(own, slots={"x.rs": (1, "")}) == [], "a listed read is accepted"
    assert say(own + own, slots={"x.rs": (1, "")}) != [], "one more is not"
    assert say("", slots={"x.rs": (1, "")}) != [], "nor a row nothing uses"
    assert say(old, slots={"x.rs": (1, "")}, pairs={"x.rs": ""}) == [], "a listed pair is accepted"
    assert say("", pairs={"x.rs": ""}) != [], "a pair that is gone leaves the list"
    assert say("// azos_sched::task_domain(i)\nlet k = azos_sched::domain_of_tid(tid);") == [], "a comment and the helper are no reads"
    print("self-test ok")


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        self_test()
        sys.exit(0)
    errs = check()
    for e in errs:
        print(e)
    sys.exit(1 if errs else 0)
