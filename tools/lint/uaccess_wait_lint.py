#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Lint: nothing inside a user-copy section (`uaccess::enter()`) waits for another CPU.

The CPU that clears or parks a user page-table word shoots it down and then waits for every open section (`wait_readers`).
A section that waits for that CPU (a walk that spins on a parked word, a fault-in, a shootdown) is waited on in turn: neither moves.
So from `enter()` to the end of its block the code may call no waiting walk, and the translations a section uses
(`resident`, `translate_user_{readable,writable}_nofault`) must never reach one. Wait outside the section and retry.

  python3 tools/lint/uaccess_wait_lint.py               check
  python3 tools/lint/uaccess_wait_lint.py --self-test   the lint's own canaries
"""
import glob
import os
import re
import sys

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../.."))
WAITS = (
    "translate", "translate_user", "user_leaf", "l0_read", "l1_read", "l1_load", "wait_readers", "wait_out_parked_fault", "settled", "user_frame",
    "user_write_would_be_permitted", "user_exec_is_set", "demand_fault", "tlb_shootdown", "user_shootdown", "shootdown_user_range",
)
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
