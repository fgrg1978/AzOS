#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Lint: a ring-3 program maps a memory object another program handed it only as a loan (`azos_libsys::mem::borrow`).

A plain map ends the program when the lender takes the object back. Comments and strings are removed first. In
userspace/{services,drivers,lib} (test programs and benches measure the plain map itself):
  L1  `shm_map_typed(H)` or `mem::map(&H)` where H is not bound in the same function by a creation (`shm_create_typed`,
      `mem::create`) or by a lookup of what the kernel granted the row (`cap_lookup`). Every binding of H counts.
  L2  `SYS_MO_MAP`, `SHM_MAP_LOAN` or an alias of `shm_map_typed`: a map this lint cannot follow.

  lent_map_lint.py [--self-test]
"""
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = azos_tools.ROOT
DIRS = ("userspace/services/", "userspace/drivers/", "userspace/lib/")

MAP = re.compile(r"\b(shm_map_typed|mem::map)\s*\(")
ARG = re.compile(r"\s*&?\s*(\w+)\s*(?:as\s+[\w:]+\s*)?,?\s*\)")
OWN = re.compile(r"\b(?:shm_create_typed|mem::create|cap_lookup)\s*\(")
OPAQUE = re.compile(r"\bSYS_MO_MAP\b|\bSHM_MAP_LOAN\b|\bshm_map_typed\b(?!\s*\()")
IMPORT = re.compile(r"\buse\s[^;]*;")
ALIAS = re.compile(r"\bshm_map_typed\s+as\s|\bmem::map\s*(?:;|as\s)|\bmem::\{[^}]*\bmap\b")
FN = re.compile(r"\bfn\s+\w+")


def blank(m):
    return re.sub(r"[^\n]", " ", m.group(0))


def strip(text):
    text = re.sub(r"//[^\n]*", blank, text)
    text = re.sub(r"/\*.*?\*/", blank, text, flags=re.S)
    text = re.sub(r'"(?:\\.|[^"\\])*"', blank, text, flags=re.S)
    return re.sub(r"'(?:\\.|[^'\\])'", blank, text)


def body_end(t, start):
    depth = 0
    for i in range(start, len(t)):
        if t[i] == "{":
            depth += 1
        elif t[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return len(t)


def function_of(t, pos):
    """The innermost function around `pos`: its text up to `pos`, or None."""
    best = None
    for m in FN.finditer(t, 0, pos):
        brace = t.find("{", m.end())
        semi = t.find(";", m.end())
        if brace < 0 or brace > pos or (0 <= semi < brace and "[" not in t[m.end():semi]):
            continue
        if body_end(t, brace) > pos:
            best = t[m.start():pos]
    return best


def visible(scope):
    """`scope` without the blocks that ended before its last byte, nor the patterns that named things for them."""
    while True:
        cut = re.sub(r"\b(?:if|while|for|match)\b[^;{}]*\{[^{}]*\}|\{[^{}]*\}", " ", scope)
        if cut == scope:
            return scope
        scope = cut


def owned(scope, name, seen=()):
    """Is every binding of `name` in `scope` a creation, a granted row handle, or another owned name?"""
    if name in seen:
        return False
    word = re.escape(name)
    assigned = re.findall(r"(?:^|[;{}])\s*" + word + r"\s*=(?!=)([^;]*)", scope)
    scope = visible(scope)
    if re.search(r"\|[^|\n;]*\b" + word + r"\b[^|\n;]*\|", scope) or re.search(r"\bfor\s+[^;{]*\b" + word + r"\b[^;{]*\bin\b", scope):
        return False
    whole = re.findall(r"\blet\s+(?:mut\s+)?(?:(?:Ok|Some)\s*\(\s*)?(?:mut\s+)?" + word + r"\b\s*\)?\s*(?::[^=;]+)?=(?!=)([^;]*)", scope)
    if len(whole) != len(re.findall(r"\blet\s+[^=;]*\b" + word + r"\b[^=;]*=(?!=)", scope)) or not whole:
        return False
    whole += assigned
    for value in whole:
        if OWN.search(value):
            continue
        cast = re.fullmatch(r"\s*(\w+)\s+as\s+[\w:]+\s*", value)
        if cast is None:
            return False
        source = cast.group(1)
        # `let cap = cap as Word`: the earlier binding of the same name is judged by the loop.
        if source != name and not owned(scope, source, seen + (name,)):
            return False
    return any(OWN.search(v) for v in whole) or any(not re.match(r"\s*" + word + r"\b", v) for v in whole)


def scan_text(text):
    """[(rule, line)] of one file."""
    t = strip(text)
    out = []
    for m in MAP.finditer(t):
        arg = ARG.match(t, m.end())
        scope = function_of(t, m.start())
        if arg is None or scope is None or not owned(scope, arg.group(1)):
            out.append(("L1", t.count("\n", 0, m.start()) + 1))
    for m in [*OPAQUE.finditer(IMPORT.sub(blank, t)), *ALIAS.finditer(t)]:
        out.append(("L2", t.count("\n", 0, m.start()) + 1))
    return out


def files():
    out = subprocess.run(["git", "ls-files", "*.rs"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    return [f for f in out.splitlines() if f.startswith(DIRS) and "/tests/" not in f and os.path.isfile(os.path.join(ROOT, f))]


CASES = [
    ("L1", "a handle a request carried", "fn f(req: &Req) { let va = sys::shm_map_typed(req.moved_cap); }"),
    ("L1", "a handle the caller passed in", "fn f(cap: Word) { let va = sys::shm_map_typed(cap as Word); }"),
    ("L1", "a page a reply lent", "fn f() { let Some(page) = c.lent() else { return }; let va = sys::shm_map_typed(page.raw()); }"),
    ("L1", "a received handle bound to a name", "fn f(m: &M) { let cap = m.caps[0]; sys::shm_map_typed(cap); }"),
    ("L1", "a typed received handle", "fn f(shm: &Cap<Shm>) { let p = sys::mem::map(shm); }"),
    ("L1", "a creation in another function", "fn a() { let cap = sys::shm_create_typed(1, 3); } fn b(cap: W) { sys::shm_map_typed(cap); }"),
    ("L1", "a name bound again to a received handle",
     "fn f(m: &M) { let cap = sys::shm_create_typed(1, 3); let cap = m.cap; sys::shm_map_typed(cap); }"),
    ("L1", "a name assigned a received handle",
     "fn f(m: &M) { let mut cap = sys::shm_create_typed(1, 3); cap = m.cap; sys::shm_map_typed(cap); }"),
    ("L1", "a received handle assigned in a branch",
     "fn f(m: &M) { let mut cap = sys::shm_create_typed(1, 3); if m.big { cap = m.cap; } sys::shm_map_typed(cap); }"),
    ("L1", "a name a pattern around the map binds",
     "fn f(m: &M) { let cap = sys::shm_create_typed(1, 3); if let Some(cap) = m.cap { sys::shm_map_typed(cap); } }"),
    ("L1", "a closure parameter", "fn f() { let cap = sys::shm_create_typed(1, 3); r.map(|cap| sys::shm_map_typed(cap)); }"),
    ("L1", "a loop over what came", "fn f(m: &M) { for cap in m.caps { sys::shm_map_typed(cap); } }"),
    ("L1", "a creation only in a comment", "fn f(cap: W) { // let cap = shm_create_typed(1)\n sys::shm_map_typed(cap); }"),
    ("L1", "a cast of a received handle", "fn f(h: W) { let cap = h as Word; sys::shm_map_typed(cap); }"),
    ("L2", "a raw map call", "fn f(h: W) { unsafe { syscall2(SYS_MO_MAP, h as u64, 0) }; }"),
    ("L2", "a renamed map", "use sys::shm_map_typed as attach;"),
    ("L2", "the typed map imported bare", "use sys::mem::{create, map}; fn f(s: &S) { map(s); }"),
    ("L2", "the map as a value", "fn f(h: W) { let g = sys::shm_map_typed; g(h); }"),
]
CLEAN = [
    "fn f() { let cap = sys::shm_create_typed(1, sys::SHM_RW); let va = sys::shm_map_typed(cap as abi::Word); }",
    "fn f() { let cap = sys::shm_create_typed(1, 3); let cap = cap as Word; let va = sys::shm_map_typed(cap); }",
    "fn f(key: u32) { let cap = sys::cap_lookup(sys::ty::SHM.raw(), key); if cap < 0 { return; } sys::shm_map_typed(cap as W); }",
    "fn f() { let Ok(obj) = sys::mem::create(\n pages,\n 3) else { fail() }; let Ok(m) = sys::mem::map(&obj) else { fail() }; }",
    "fn f(m: &M) { if let Some((cap, n)) = m.old { return n; } let cap = sys::shm_create_typed(1, 3); sys::shm_map_typed(cap); }",
    "fn f(cap: W) { let loan = sys::CapRef::from_raw(cap).and_then(|c| sys::mem::borrow(c).ok()); }",
    "use sys::{shm_create_typed, shm_map_typed, PAGE_SIZE};",
    "// a server never calls shm_map_typed(cap) on what a client lent (SYS_MO_MAP)",
    "fn f() { sys::mem::map_anon(4096, P); }",
]


def self_test():
    bad = [f"{what} passes" for rule, what, text in CASES if rule not in {r for r, _ in scan_text(text)}]
    bad += [f"clean source flagged: {text}" for text in CLEAN if scan_text(text)]
    for line in bad:
        print(f"self-test: {line}")
    return 1 if bad else 0


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    if argv:
        print(__doc__)
        return 2
    maps = 0
    bad = 0
    for f in files():
        with open(os.path.join(ROOT, f), encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        maps += len(MAP.findall(strip(text)))
        for rule, line in scan_text(text):
            bad += 1
            print(f"{f}:{line}: {rule} a handle this function did not make or look up is mapped for good: use mem::borrow")
    if maps == 0:
        print("lent_map_lint.py: no map call found: the names it looks for changed")
        return 1
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
