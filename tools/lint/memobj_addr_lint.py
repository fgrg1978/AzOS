#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Lint: a `pub fn` of the memory-object table that hands out a kernel address of a frame refuses file pages or marks them.

A store through a kernel address into a frame of a Paged object (a cached file page) is seen by no page table: the page is
never written back unless the object records it. Every `pub fn` of `crates/core/mm/src/memobj.rs` and `memobj/*.rs`
whose body turns a frame into a kernel address (`phys_to_virt(`, `frame_bytes(`) must show one of
  - a refusal of `MemKind::Paged`, or a pass of only `Anon | Contig` (the kernel pins and span views reject file pages by kind),
  - `kernel_store(` (the page is recorded dirty and charged),
  - `WordRead` (the closure gets a load-only view),
or be listed in tools/lint/areas/mm/memobj_addr.tsv (name, TAB, why it is safe).

  python3 tools/lint/memobj_addr_lint.py               check
  python3 tools/lint/memobj_addr_lint.py --self-test   the lint's own canaries
"""
import glob
import os
import re
import sys

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../.."))
SRC = ("crates/core/mm/src/memobj.rs", "crates/core/mm/src/memobj/*.rs")
ALLOW = "tools/lint/areas/mm/memobj_addr.tsv"
ADDR = ("phys_to_virt(", "frame_bytes(")
SAFE = ("MemKind::Paged", "MemKind::Anon | MemKind::Contig", "kernel_store(", "WordRead")
PUB_FN = re.compile(r"^pub fn (\w+)", re.M)


def allowed(text):
    out = {}
    for line in text.splitlines():
        if line and not line.startswith("#"):
            name, _, why = line.partition("\t")
            out[name.strip()] = why.strip()
    return out


def bad_fns(src, allow):
    cut = src.find("#[cfg(test)]\nmod tests")
    src = src if cut < 0 else src[:cut]
    bad = []
    for m in PUB_FN.finditer(src):
        end = src.find("\n}\n", m.start())
        body = src[m.start():end if end >= 0 else len(src)]
        if any(a in body for a in ADDR) and not any(s in body for s in SAFE):
            if not allow.get(m.group(1)):
                bad.append(m.group(1))
    return bad


def check():
    with open(os.path.join(ROOT, ALLOW)) as f:
        allow = allowed(f.read())
    bad, seen = [], set()
    for pat in SRC:
        for path in sorted(glob.glob(os.path.join(ROOT, pat))):
            with open(path) as f:
                src = f.read()
            seen.update(m.group(1) for m in PUB_FN.finditer(src))
            bad += [f"{os.path.relpath(path, ROOT)}: pub fn {n} hands out a kernel address without refusing Paged or marking the page" for n in bad_fns(src, allow)]
    bad += [f"{ALLOW}: {n} names no pub fn" for n in allow if n not in seen]
    return bad


def self_test():
    ok = "pub fn a() {\n    let va = phys_to_virt(p);\n    if k == MemKind::Paged { return; }\n}\n"
    leak = "pub fn b() {\n    let va = phys_to_virt(p);\n}\n"
    kinds = "pub fn e() {\n    if !matches!(k, MemKind::Anon | MemKind::Contig) { return; }\n    phys_to_virt(p);\n}\n"
    marked = "pub fn c() {\n    let b = frame_bytes(p);\n    kernel_store(o, 1);\n}\n"
    assert bad_fns(ok + marked + kinds, {}) == [], "a refusal or a mark is accepted"
    assert bad_fns(leak, {}) == ["b"], "an unrefused address is found"
    assert bad_fns(leak, {"b": "why"}) == [], "a listed function is accepted"
    assert bad_fns(leak, {"b": ""}) == ["b"], "a listed function needs its reason"
    assert bad_fns("pub fn d() {}\n#[cfg(test)]\nmod tests {\n}\n", {}) == [], "no address, no finding"
    print("self-test ok")


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        self_test()
        sys.exit(0)
    errs = check()
    for e in errs:
        print(e)
    sys.exit(1 if errs else 0)
