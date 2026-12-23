#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Unsafe location: unsafe code lives in the unsafe core, and the debt outside it only shrinks.

tools/lint/unsafe_core.tsv lists the modules allowed to carry unsafe,
`GLOB<TAB>AREA<TAB>REASON` (MAINTAINERS.tsv glob syntax). Every file with
unsafe that a row matches must be owned by AREA, and every row must match one.
tools/lint/unsafe_debt.tsv lists each other file that carries unsafe,
`PATH<TAB>SITES`, with sites counted as tools/lint/unsafe_budget.py counts them
(blocks + fns + impls + attrs, tests excluded). A file with unsafe outside the
core and without a row, or above its row, fails. A row above its file, or the
row of a file that is clean or in the core, is stale and fails too until
--update-debt shrinks it, so a removed site cannot silently come back.

  unsafe_location.py                check the tree, then the canaries on it (the gate row)
  unsafe_location.py --update-debt  shrink the debt to the tree; refuses any growth
  unsafe_location.py --report       allowed set, debt per area, top debt files
  unsafe_location.py --self-test    the tool's canaries, on fixtures
"""
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "."))
import area_tables
import maintainers_lint
import unsafe_budget

ROOT = unsafe_budget.ROOT
CORE = "tools/lint/unsafe_core.tsv"
DEBT = "tools/lint/unsafe_debt.tsv"
DEBT_HEADER = (
    "# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only\n"
    "# SPDX-FileCopyrightText: 2026 Fernando Rodriguez\n"
    "# Unsafe debt (tools/lint/unsafe_location.py): files with unsafe outside\n"
    "# tools/lint/unsafe_core.tsv and their sites. Rows only shrink or go:\n"
    "# python3 tools/lint/unsafe_location.py --update-debt\n"
    "# path\tsites\n"
)


def _rows(path):
    try:
        for ln, line in enumerate(area_tables.lines(path), 1):
            line = line.rstrip("\n")
            if line and not line.startswith("#"):
                yield ln, line.split("\t")
    except ValueError as e:
        raise SystemExit(str(e))


def read_core(path):
    """-> [(glob, area, [regex])]."""
    core = []
    for ln, p in _rows(path):
        if len(p) != 3 or not all(p):
            raise SystemExit(f"{path}:{ln}: want GLOB<TAB>AREA<TAB>REASON, got {p!r}")
        core.append((p[0], p[1], [maintainers_lint.to_regex(g) for g in maintainers_lint.expand_braces(p[0])]))
    return core


def read_debt(path):
    debt = {}
    for ln, p in _rows(path):
        if len(p) != 2 or not p[1].isdigit() or int(p[1]) < 1 or p[0] in debt:
            raise SystemExit(f"{path}:{ln}: want a new PATH<TAB>SITES with SITES >= 1, got {p!r}")
        debt[p[0]] = int(p[1])
    return debt


def write_debt(path, debt):
    area_tables.write(path, DEBT_HEADER, (f"{k}\t{debt[k]}\n" for k in sorted(debt)))


def sites(root):
    """-> {path: sites} for the tracked files with at least one unsafe site."""
    out = {}
    for rel, (counts, _) in unsafe_budget.file_counts(root).items():
        n = sum(counts.values())
        if n:
            out[rel] = n
    return out


def core_row(rel, core):
    for row in core:
        if any(r.match(rel) for r in row[2]):
            return row
    return None


def owners(root, files):
    rules = maintainers_lint.read_table(os.path.join(root, maintainers_lint.TABLE))
    return maintainers_lint.judge(list(files), rules)[2]


def judge(cur, core, debt, owner):
    """-> (grew, stale) message lists."""
    grew, stale = [], []
    hit = {}
    for rel in sorted(cur):
        row = core_row(rel, core)
        if row:
            hit[row[0]] = True
            if owner.get(rel) != row[1]:
                grew.append(f"{rel}: in core row {row[0]} of {row[1]}, but owned by {owner.get(rel, 'nobody')}")
            if rel in debt:
                stale.append(f"{rel}: in the core, delete its debt row")
        elif rel not in debt:
            grew.append(f"{rel}: {cur[rel]} unsafe sites outside the unsafe core (tools/lint/unsafe_core.tsv)")
        elif cur[rel] > debt[rel]:
            grew.append(f"{rel}: unsafe debt {debt[rel]} -> {cur[rel]}")
        elif cur[rel] < debt[rel]:
            stale.append(f"{rel}: unsafe debt {debt[rel]} -> {cur[rel]}")
    stale += [f"{rel}: no unsafe left, delete its debt row" for rel in sorted(debt) if rel not in cur]
    stale += [f"core row {g} matches no file with unsafe" for g, _, _ in core if g not in hit]
    return grew, stale


def load(root):
    cur = sites(root)
    core = read_core(os.path.join(root, CORE))
    path = os.path.join(root, DEBT)
    debt = read_debt(path) if area_tables.exists(path) else {}
    return cur, core, debt, owners(root, cur)


def check(root):
    if not area_tables.exists(os.path.join(root, DEBT)):
        print(f"FAIL: {DEBT} is missing")
        return 1
    cur, core, debt, owner = load(root)
    grew, stale = judge(cur, core, debt, owner)
    for m in grew:
        print("FAIL (unsafe outside the core grew): " + m)
    for m in stale:
        print("FAIL (stale): " + m)
    if grew or stale:
        if stale and not grew:
            print("shrink the debt in the same commit: python3 tools/lint/unsafe_location.py --update-debt")
        return 1
    fails = canary(cur, core, debt, owner)
    if fails:
        print("FAIL (canary): " + "; ".join(fails))
        return 1
    print(f"unsafe location ok: {sum(1 for r in cur if core_row(r, core))} core files, "
          f"debt {sum(debt.values())} sites in {len(debt)} files")
    return 0


def update_debt(root):
    cur, core, debt, owner = load(root)
    grew, _ = judge(cur, core, debt, owner)
    if grew:
        for m in grew:
            print("REFUSED (the debt only shrinks): " + m)
        return 1
    write_debt(os.path.join(root, DEBT), {r: n for r, n in cur.items() if r in debt and not core_row(r, core)})
    return 0


def report(root):
    cur, core, debt, _ = load(root)
    owner = owners(root, debt)
    inside = [r for r in cur if core_row(r, core)]
    print(f"core: {len(core)} rows, {len(inside)} files, {sum(cur[r] for r in inside)} sites")
    per = {}
    for rel, n in debt.items():
        a = per.setdefault(owner.get(rel, "?"), [0, 0])
        a[0] += 1
        a[1] += n
    print(f"debt: {len(debt)} files, {sum(debt.values())} sites\n  area\tfiles\tsites")
    for area, (f, n) in sorted(per.items(), key=lambda kv: -kv[1][1]):
        print(f"  {area}\t{f}\t{n}")
    print("top debt files:")
    for rel in sorted(debt, key=lambda r: (-debt[r], r))[:10]:
        print(f"  {debt[rel]}\t{rel}\t{owner.get(rel, '?')}")
    return 0


def canary(cur, core, debt, owner):
    """The discriminating cases on (cur, core, debt): -> list of failures."""
    fails = []

    def expect(name, c, want_grew, want_stale):
        g, s = judge(c, core, debt, owner)
        if bool(g) != want_grew or bool(s) != want_stale:
            fails.append(f"{name}: grew={g[:2]} stale={s[:2]}")

    expect("tree as it is", cur, False, False)
    if debt:
        first = sorted(debt)[0]
        expect("a debt file that grows", {**cur, first: cur[first] + 1}, True, False)
        expect("a debt file that shrinks", {**cur, first: cur[first] - 1} if cur[first] > 1
               else {k: v for k, v in cur.items() if k != first}, False, True)
    expect("a new file with unsafe", {**cur, "crates/canary/src/lib.rs": 1}, True, False)
    inside = sorted(r for r in cur if core_row(r, core))
    if inside:
        expect("a core file that grows", {**cur, inside[0]: cur[inside[0]] + 1}, False, False)
    else:
        fails.append("no core file with unsafe")
    return fails


def self_test():
    fails = []

    def eq(name, got, want):
        if got != want:
            fails.append(f"{name}: got {got!r}, want {want!r}")

    with tempfile.TemporaryDirectory() as root:
        unsafe_budget._put(root, maintainers_lint.TABLE, "**\tother\nk/**\tk\n")
        unsafe_budget._put(root, "k/Cargo.toml", "")
        unsafe_budget._put(root, "k/src/hw.rs", "pub unsafe fn a() {}\n")
        unsafe_budget._put(root, "a/Cargo.toml", "")
        unsafe_budget._put(root, "a/src/lib.rs", "fn f() { unsafe { g() } unsafe { g() } }\n#[cfg(test)]\nmod t { fn h() { unsafe { g() } } }\n")
        unsafe_budget._put(root, "a/src/clean.rs", "fn c() {}\n")
        unsafe_budget._put(root, CORE, "# c\nk/src/hw.rs\tk\thardware\n")
        unsafe_budget._put(root, DEBT, "a/src/lib.rs\t2\n")
        subprocess.run(["git", "-C", root, "init", "-q"], check=True)
        subprocess.run(["git", "-C", root, "add", "-A"], check=True)

        def run(*argv):
            old = sys.argv, sys.stdout
            sys.argv, sys.stdout = ["unsafe_location.py"] + list(argv), open(os.devnull, "w")
            try:
                return main(root)
            finally:
                sys.stdout.close()
                sys.argv, sys.stdout = old

        eq("sites skip tests", sites(root), {"k/src/hw.rs": 1, "a/src/lib.rs": 2})
        eq("equal passes", run(), 0)
        eq("canaries on the fixture", canary(*load(root)), [])
        unsafe_budget._put(root, "k/src/hw.rs", "pub unsafe fn a() {}\npub unsafe fn b() {}\n")
        eq("core growth passes", run(), 0)
        unsafe_budget._put(root, "a/src/clean.rs", "fn c() { unsafe { g() } }\n")
        eq("new file fails", run(), 1)
        eq("update refuses a new file", run("--update-debt"), 1)
        eq("refused update leaves the debt", read_debt(os.path.join(root, DEBT)), {"a/src/lib.rs": 2})
        unsafe_budget._put(root, "a/src/clean.rs", "fn c() {}\n")
        unsafe_budget._put(root, "a/src/lib.rs", "fn f() { unsafe { g() } unsafe { g() } unsafe { g() } }\n")
        eq("growth fails", run(), 1)
        eq("update refuses growth", run("--update-debt"), 1)
        unsafe_budget._put(root, "a/src/lib.rs", "fn f() { unsafe { g() } }\n")
        eq("shrink is stale", run(), 1)
        eq("update shrinks", (run("--update-debt"), read_debt(os.path.join(root, DEBT))), (0, {"a/src/lib.rs": 1}))
        eq("shrunk passes", run(), 0)
        unsafe_budget._put(root, "a/src/lib.rs", "fn f() {}\n")
        eq("clean file is stale", run(), 1)
        eq("update deletes the row", (run("--update-debt"), read_debt(os.path.join(root, DEBT))), (0, {}))
        eq("no debt passes", run(), 0)
        unsafe_budget._put(root, CORE, "k/src/hw.rs\tother\thardware\n")
        eq("core row of the wrong area fails", run(), 1)
        unsafe_budget._put(root, CORE, "k/src/hw.rs\tk\thardware\nk/src/none.rs\tk\tnothing\n")
        eq("core row matching nothing fails", run(), 1)
        for table, bad in ((CORE, "k/**\tk\n"), (CORE, "k/**\tk\t\n"), (DEBT, "a/src/lib.rs\tx\n"),
                           (DEBT, "a/src/lib.rs\t0\n"), (DEBT, "a/x.rs\t1\na/x.rs\t1\n")):
            unsafe_budget._put(root, table, bad)
            try:
                (read_core if table == CORE else read_debt)(os.path.join(root, table))
                fails.append(f"malformed {table} accepted: {bad!r}")
            except SystemExit:
                pass
    if fails:
        print("unsafe_location self-test FAILED:\n  " + "\n  ".join(fails))
        return 1
    print("unsafe_location self-test ok")
    return 0


def main(root=ROOT):
    args = sys.argv[1:]
    if args == ["--self-test"]:
        return self_test()
    if args == ["--update-debt"]:
        return update_debt(root)
    if args == ["--report"]:
        return report(root)
    if args:
        print(__doc__)
        return 2
    return check(root)


if __name__ == "__main__":
    sys.exit(main())
