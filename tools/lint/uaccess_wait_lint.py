#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Lint: nothing inside a user-copy section (`uaccess::enter()`) waits for another CPU, or sleeps.

The CPU that clears or parks a user page-table word shoots it down and then waits for every open section (`wait_readers`).
A section that waits for that CPU (a walk that spins on a parked word, a fault-in, a shootdown) is waited on in turn: neither moves.
So from `enter()` to the end of its block the code may call no waiting walk, and the translations a section uses
(`resident`, `translate_user_{readable,writable}_nofault`) must never reach one. Wait outside the section and retry.
The window that lets the kernel reach user memory (`user_access()`: SUM, PAN, SMAP) is opened only inside a section: a task that
sleeps in it hands the CPU over with user memory open. A closure given to `with_frame` runs in the window and is held to the same.

  python3 tools/lint/uaccess_wait_lint.py               check
  python3 tools/lint/uaccess_wait_lint.py --self-test   the lint's own canaries
"""
import glob
import os
import re
import sys

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../.."))
WAITS = (
    "translate", "translate_user", "fault_in_user", "prepare_write", "user_leaf", "l0_read", "l1_read", "l1_load", "wait_readers", "wait_out_parked_fault", "settled", "user_frame",
    "user_write_would_be_permitted", "user_exec_is_set", "demand_fault", "tlb_shootdown", "user_shootdown", "shootdown_user_range",
)
SLEEPS = ("schedule", "do_schedule", "might_sleep", "might_wait_device", "might_fault", "task_yield", r"task_block\w*", r"(?:wq_)?block_current",
          r"block_until\w*", r"wait_if\w*", "with_frame", "copy_out", "copy_in", "copy_user")
WAITS += SLEEPS
# Opens a window by itself to see lockdep report the switch in it.
WINDOW_TESTS = ("kernel/src/boot/sched/ktests/user_window.rs",)
WINDOW = re.compile(r"\.\s*user_access\(\)")
WALKING = re.compile(r"\bwalking\(")
WAIT_CALL = re.compile(r"\b(" + "|".join(WAITS) + r")\(")
SECTION = re.compile(r"\buaccess::enter\(\)|\blet\s+_\w+\s*=\s*enter\(\)")
# Functions a section runs through: no waiting call in them.
NOWAIT = {
    "crates/core/mm/src/uaccess.rs": ("resident",),
    "crates/core/mm/src/vmm_walk.rs": ("translate_user_writable_nofault", "translate_user_readable_nofault"),
}
NOWAIT_WALK = "crates/core/mm/src/vmm_walk.rs"


def strip(src):
    src = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), src, flags=re.S)
    return re.sub(r"//[^\n]*", "", src)


def block_after(src, p):
    """The text from `p` to the end of the block that holds it."""
    depth, i = 0, p
    while i >= 0:
        c = src[i]
        if c == "}":
            depth += 1
        elif c == "{":
            if depth == 0:
                break
            depth -= 1
        i -= 1
    depth, j = 0, i + 1
    while j < len(src):
        c = src[j]
        if c == "{":
            depth += 1
        elif c == "}":
            if depth == 0:
                break
            depth -= 1
        j += 1
    return src[p:j]


def argument(src, p):
    """The text from `p`, just after a `(`, to the `)` that closes it."""
    depth, j = 1, p
    while j < len(src) and depth:
        depth += {"(": 1, ")": -1}.get(src[j], 0)
        j += 1
    return src[p:j]


def fn_body(src, name):
    m = re.search(r"\bfn\s+" + name + r"\b[^{;]*\{", src)
    if not m:
        return None
    depth, j = 0, m.end()
    while j < len(src):
        c = src[j]
        if c == "{":
            depth += 1
        elif c == "}":
            if depth == 0:
                break
            depth -= 1
        j += 1
    return src[m.end():j]


def line_of(src, p):
    return src.count("\n", 0, p) + 1


def sections(path, src):
    out = []
    code = strip(src)
    for m in SECTION.finditer(code):
        for w in WAIT_CALL.finditer(block_after(code, m.end())):
            out.append(f"{path}:{line_of(code, m.end() + w.start())}: {w.group(1)}() inside a user-copy section waits for a CPU that waits for the section")
    for m in WALKING.finditer(code):
        for w in WAIT_CALL.finditer(argument(code, m.end())):
            out.append(f"{path}:{line_of(code, m.end() + w.start())}: {w.group(1)}() inside a walking() section waits for a CPU that waits for the section")
    return out


def closing(src, p):
    """The end of the bracket group that opens at `p`."""
    depth, j = 0, p
    while j < len(src):
        if src[j] in "([{":
            depth += 1
        elif src[j] in ")]}":
            depth -= 1
            if depth == 0:
                break
        j += 1
    return j


def windows(path, src):
    """Every window lies in a section, and no closure that runs in one waits or sleeps."""
    out = []
    code = strip(src)
    inside = [(m.end(), m.end() + len(block_after(code, m.end()))) for m in SECTION.finditer(code)]
    for w in WINDOW.finditer(code):
        if not any(a <= w.start() < b for a, b in inside):
            out.append(f"{path}:{line_of(code, w.start())}: user_access() outside a user-copy section: the task can sleep with user memory open")
    for m in re.finditer(r"(?<!fn )\bwith_frame\(", code):
        end = closing(code, m.end() - 1)
        body, at = code[m.end():end], m.end()
        name = re.search(r",\s*(\w+)\s*$", body)
        if name:
            for d in re.finditer(r"\blet\s+" + name.group(1) + r"\s*=\s*\|[^|]*\|\s*\{", code):
                at = d.end() - 1
                body = code[at:closing(code, at)]
        for w in WAIT_CALL.finditer(body):
            out.append(f"{path}:{line_of(code, at + w.start())}: {w.group(1)}() in a closure that runs inside a user-copy section")
    return out


def walks(path, src):
    out = []
    code = strip(src)
    for name in NOWAIT.get(path, ()):
        body = fn_body(code, name)
        if body is None:
            out.append(f"{path}: {name} not found: the lint's table is stale")
            continue
        for w in WAIT_CALL.finditer(body):
            out.append(f"{path}: {name} calls {w.group(1)}(), a waiting walk, on a path a section takes")
        if path == NOWAIT_WALK and "user_leaf_nowait(" not in body:
            out.append(f"{path}: {name} does not walk with user_leaf_nowait")
    return out


def check():
    errs = []
    files = sorted(glob.glob(os.path.join(ROOT, "crates/**/*.rs"), recursive=True) + glob.glob(os.path.join(ROOT, "kernel/src/**/*.rs"), recursive=True))
    for path in files:
        rel = os.path.relpath(path, ROOT)
        if "/tests/" in rel or rel.endswith("_tests.rs"):
            continue
        with open(path) as f:
            src = f.read()
        if rel in NOWAIT:
            errs += walks(rel, src)
        if "enter()" in src or "walking(" in src:
            errs += sections(rel, src)
        if ("user_access()" in src or "with_frame(" in src) and rel not in WINDOW_TESTS:
            errs += windows(rel, src)
    for rel in NOWAIT:
        if not os.path.exists(os.path.join(ROOT, rel)):
            errs.append(f"{rel}: missing")
    return errs


def self_test():
    bad = "fn f() {\n    {\n        let _s = enter();\n        let pa = translate_user(pt, va, true);\n    }\n}\n"
    good = "fn f() {\n    {\n        let _s = enter();\n        let pa = resident(pt, va);\n    }\n    translate_user(pt, va, true);\n}\n"
    held = "fn f() {\n    let _s = enter();\n    // translate_user( in a comment\n    resident(pt, va);\n}\n"
    other = "fn f() {\n    let _s = uaccess::enter();\n    wait_readers();\n}\n"
    assert sections("x.rs", bad) != [], "a waiting walk in the section is found"
    assert sections("x.rs", good) == [], "the wait after the section is accepted"
    assert sections("x.rs", held) == [], "a comment is not a call"
    assert sections("x.rs", other) != [], "a section of another file is found"
    sleeps = "fn f() {\n    let _s = enter();\n    task_yield();\n}\n"
    assert sections("x.rs", sleeps) != [], "a sleep in the section is found"
    copies = "fn f() {\n    let _s = enter();\n    copy_user(pt, va, k);\n}\n"
    assert sections("x.rs", copies) != [], "a copy that faults pages in is found"
    assert sections("x.rs", copies.replace("copy_user", "move_bytes")) == [], "a copy that does not is accepted"
    bare = "fn f() {\n    { let _s = enter(); }\n    let _ua = ARCH.user_access();\n}\n"
    assert windows("x.rs", bare) != [], "a window outside a section is found"
    assert windows("x.rs", "fn f() {\n    let _s = enter();\n    let _ua = ARCH.user_access();\n}\n") == [], "a window in a section is accepted"
    assert windows("x.rs", "fn f() {\n    with_frame(pt, va, true, |pa| { schedule(); pa });\n}\n") != [], "a sleeping closure is found"
    named = "fn f() {\n    let cas = |pa: usize| {\n        schedule();\n    };\n    with_frame(pt, va, true, cas).unwrap_or(1);\n}\n"
    assert windows("x.rs", named) != [], "a sleeping closure given by name is found"
    assert windows("x.rs", named.replace("schedule()", "store(pa)")) == [], "a closure that does not wait is accepted"
    assert sections("x.rs", "fn f() { walking(|| look(l1_read(p))); }\n") != [], "a wait in a walking() closure is found"
    assert sections("x.rs", "fn f() { walking(|| look(p)); l1_read(p); }\n") == [], "a wait after it is accepted"
    p = "crates/core/mm/src/vmm_walk.rs"
    nf = "fn translate_user_writable_nofault(a: usize) { user_leaf_nowait(a); }\nfn translate_user_readable_nofault(a: usize) { user_leaf_nowait(a); }\n"
    assert walks(p, nf) == [], "the nofault walks are accepted"
    assert walks(p, nf.replace("user_leaf_nowait(a)", "user_leaf(a)")) != [], "a nofault walk that waits is found"
    assert walks(p, "fn translate_user_writable_nofault(a: usize) { 1 }\nfn translate_user_readable_nofault(a: usize) { user_leaf_nowait(a); }\n") != [], "a nofault walk off the no-wait path is found"
    assert walks(p, "fn other() {}\n") != [], "a missing function is reported"
    print("self-test ok")


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        self_test()
        sys.exit(0)
    errs = check()
    for e in errs:
        print(e)
    sys.exit(1 if errs else 0)
