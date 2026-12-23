#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Lint: a leaf table of a running space is read only where nothing can free it meanwhile.

A promotion or a fork takes a leaf table out of a space that runs and frees it once every read section has ended (`uaccess::wait_readers`).
A walk outside one may read a table somebody else has by then. So a raw walk (the names in RAW, or an `l0` table reached by hand) is
accepted inside the argument of `uaccess::walking(..)`, and anywhere else only in a function with a row in tools/lint/areas/*/leaf_reads.tsv:

  path, TAB, function, TAB, raw walks in it, TAB, why nothing frees the table: one of WHY, TAB, one line

The count is exact: one more walk in a listed function fails until somebody has looked at it. An entry kept from a walk until a lock is taken
is looked up again with `vmm::leaf0_again`.

  python3 tools/lint/leaf_reads_lint.py               check
  python3 tools/lint/leaf_reads_lint.py --list        every site outside a section, as rows
  python3 tools/lint/leaf_reads_lint.py --self-test   the lint's own canaries
"""
import glob
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
from arch_cfg_lint import strip_rust  # noqa: E402

ROOT = azos_tools.ROOT
TABLES = "tools/lint/areas/*/leaf_reads.tsv"
MM = "crates/core/mm/src/"
WHY = {
    "lock": "the caller holds the space's lock, which every promotion takes",
    "section": "runs in its caller's read section",
    "hold": "the space is held for a fork or a permission change, and a held space promotes nothing",
    "record": "no anonymous mapping covers the block while this runs, so it cannot be promoted",
    "private": "no CPU runs on the root and no pass of the reclaim task knows it",
    "kernel": "the kernel's own table, whose leaf tables are never freed under a walk",
    "upper": "reads the tables above a leaf table only, which a running space keeps until its teardown",
    "caller": "walks for its callers and answers an entry or a word: each of them has its own row or section",
}
NAMES = "walk|walk_level|walk_charged|leaf|leaf_level|translate|user_l0_leaf|for_each_leaf_in|look"
LOCAL = NAMES + "|l0_read|l0_peek|next_valid|next_present|table_words"
QUALIFIED = re.compile(r"\bvmm\s*::\s*(?:" + LOCAL + r")\s*\(")
BARE = re.compile(r"(?<![\w.:])(?:" + LOCAL + r")\s*\(")
ISA = re.compile(r"\.\s*(?:harvest_accessed|harvest_dirty|resolve_accessed_fault|resolve_dirty_fault)\s*\(")
BY_HAND = re.compile(r"\b(?:phys_to_virt|pt_word|pt_read|word_at)\s*\(\s*(?:\w*l0\w*\b|pt\s*[+,]|ARCH\s*\.\s*pte_phys\(\s*\w*l1\w*\s*\))")
FN = re.compile(r"\bfn\s+(\w+)")
SKIP = re.compile(r"/tests?/|_tests?\.rs$|/tests\.rs$|^kernel/src/ktest|^kernel/src/smokes/|/ktests?/")


def closing(src, i, pair):
    """The offset after the bracket that closes the one at `i`."""
    depth = 0
    while i < len(src):
        depth += {pair[0]: 1, pair[1]: -1}.get(src[i], 0)
        i += 1
        if depth == 0:
            break
    return i


def functions(src):
    """(start, end, name) of every function with a body."""
    out = []
    for m in FN.finditer(src):
        depth, i = 0, m.end()
        while i < len(src) and not (depth == 0 and src[i] in "{;"):
            depth += {"(": 1, "[": 1, ")": -1, "]": -1}.get(src[i], 0)
            i += 1
        if i < len(src) and src[i] == "{":
            out.append((m.start(), closing(src, i, "{}"), m.group(1)))
    return out


def walks_in(rel, src):
    """{function: [line of each raw walk outside a section]}."""
    code = strip_rust(src)
    in_vmm = rel.startswith(MM) and re.match(r"(?:vmm|cow)", os.path.basename(rel))
    marks = {m.start() for m in QUALIFIED.finditer(code)}
    if rel.startswith(MM):
        marks |= {m.start() for m in ISA.finditer(code)}
    if in_vmm:
        marks |= {m.start() for m in BARE.finditer(code) if not re.search(r"\bfn\s+$", code[:m.start()][-12:])}
        marks |= {m.start() for m in BY_HAND.finditer(code)}
    held = [(m.end() - 1, closing(code, m.end() - 1, "()")) for m in re.finditer(r"\b(?:walking|set_leaf_state)\s*\(", code)]
    tests = [(m.end() - 1, closing(code, m.end() - 1, "{}")) for m in re.finditer(r"#\[cfg\(test\)\]\s*(?:pub\s+)?mod\s+\w+\s*\{", code)]
    fns = functions(code)
    out = {}
    for at in sorted(marks):
        if any(a <= at < b for a, b in held + tests):
            continue
        around = [f for f in fns if f[0] <= at < f[1]]
        name = max(around)[2] if around else "-"
        out.setdefault(name, []).append(code.count("\n", 0, at) + 1)
    return out


def sources():
    for root in ("crates", "kernel/src"):
        for path in glob.glob(os.path.join(ROOT, root, "**/*.rs"), recursive=True):
            rel = os.path.relpath(path, ROOT)
            if not SKIP.search(rel):
                with open(path, encoding="utf-8") as f:
                    yield rel, f.read()


def rows(paths):
    out, errs = {}, []
    for path in paths:
        with open(path, encoding="utf-8") as f:
            for n, line in enumerate(f, 1):
                if not line.strip() or line.startswith("#"):
                    continue
                c = line.rstrip("\n").split("\t")
                if len(c) != 5 or not c[2].isdigit() or c[3] not in WHY or not c[4].strip():
                    errs.append(f"{os.path.relpath(path, ROOT)}:{n}: want path, function, count, one of {', '.join(WHY)}, a line of why")
                elif (c[0], c[1]) in out:
                    errs.append(f"{os.path.relpath(path, ROOT)}:{n}: {c[0]} {c[1]} has two rows")
                else:
                    out[(c[0], c[1])] = int(c[2])
    return out, errs


def compare(found, table):
    errs = []
    for (rel, fn), lines in sorted(found.items()):
        want = table.get((rel, fn), 0)
        if len(lines) != want:
            errs.append(f"{rel}:{lines[-1]}: {fn} walks a leaf table outside a read section {len(lines)} time(s), its row says {want}: use uaccess::walking "
                        f"with vmm::look, vmm::user_leaf or vmm::leaf0_again, or say in {TABLES} why nothing frees the table")
    errs += [f"{rel}: {fn} has a row in {TABLES} and no raw walk: drop it" for rel, fn in sorted(table) if (rel, fn) not in found]
    return errs


def check():
    found = {(rel, fn): lines for rel, src in sources() for fn, lines in walks_in(rel, src).items()}
    if len(found) < 10:
        return found, [f"only {len(found)} functions with a raw walk: the scan is broken"]
    table, errs = rows(sorted(glob.glob(os.path.join(ROOT, TABLES))))
    return found, errs + compare(found, table)


def self_test():
    vmm, other = MM + "vmm_x.rs", "crates/core/sched/src/x.rs"
    assert walks_in(vmm, "fn a() { let p = walk(r, v, false); }\n") == {"a": [1]}, "a bare walk of vmm is found"
    assert walks_in(vmm, "pub(crate) fn walk(r: usize) -> [u8; 2] { l0_read(p) }\n") == {"walk": [1]}, "a definition is no call"
    assert walks_in(vmm, "fn a() { uaccess::walking(|| look(r, v)); }\nfn b() { look(r, v); }\n") == {"b": [2]}, "only the section's argument is held"
    assert walks_in(vmm, "fn a() { uaccess::walking(|| 1); look(r, v); }\n") == {"a": [1]}, "a walk after the section is outside it"
    assert walks_in(vmm, "fn a() { // walk(r)\n    f(\"walk(\"); s.walk(x); }\n") == {}, "a comment, a string and a method are no walk"
    assert walks_in(vmm, "fn a() { pt_word(u_l0, 3); phys_to_virt(l0_pt + 8); phys_to_virt(l1_pt); phys_to_virt(ARCH.pte_phys(l1) + 8); }\n") == {"a": [1, 1, 1]}, "a table reached by hand"
    assert walks_in(vmm, "fn a() { pt_read(pt, v); word_at(l0_pt, 1); pt_read(l1_pt, 2); pt_peek(l0_ptr); }\n") == {"a": [1, 1]}, "a word by table and index; an entry a walk answered is no new walk"
    assert walks_in(vmm, "fn a() { fn b() { walk(r); } }\n") == {"b": [1]}, "the inner function answers"
    assert walks_in(vmm, "#[cfg(test)]\nmod t { fn a() { walk(r); } }\n") == {}, "a test's own root"
    assert walks_in(other, "fn a() { walk(r); azos_mm::vmm::translate(r, v); }\n") == {"a": [1]}, "elsewhere only a vmm name is one"
    assert walks_in(MM + "pager_x.rs", "fn a() { ARCH.harvest_accessed(r, v, 1); }\n") == {"a": [1]}, "the ISA's walks"
    one = {(vmm, "a"): [4]}
    assert compare(one, {}) and compare(one, {(vmm, "a"): 2}) and not compare(one, {(vmm, "a"): 1}), "no row, a wrong count, a right one"
    assert compare({}, {(vmm, "a"): 1}), "a stale row"
    assert SKIP.search("crates/core/mm/src/memobj/tests/kinds.rs") and not SKIP.search(vmm)
    print("self-test ok")


def main():
    if "--self-test" in sys.argv:
        self_test()
        return 0
    found, errs = check()
    if "--list" in sys.argv:
        for (rel, fn), lines in sorted(found.items()):
            print(f"{rel}\t{fn}\t{len(lines)}\t{lines}")
        return 0
    for e in errs:
        print(e)
    if not errs:
        print(f"leaf_reads_lint: ok, {len(found)} functions walk outside a section, each with its reason")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
