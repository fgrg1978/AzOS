#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Comment ratio per crate, and a ratchet that stops it growing.

A crate is the directory of the nearest Cargo.toml above a tracked .rs file
under crates/, kernel/, arch/ or userspace/ (target/, third_party/ and dot
directories are skipped). Its ratio is comment lines over all lines, blank
lines included: a line counts as `///` (outer doc), `//!` (inner doc) or `//`
(plain, and every line of a `/* */` block) when that is how it starts; a
trailing comment after code does not count.

The target is TARGET_PERMILLE. tools/lint/comment_ratio.tsv is the baseline,
one line per crate with its counts. The check fails for a crate whose ratio
is above both its baseline and the target (rounded to per mille, so one doc
line on a new item in a large crate does not move it), and for a new crate
above the target. A crate below its baseline is reported; `--write` records
it, which is how the ratchet moves down.

  comment_ratio.py              check the tree against the baseline
  comment_ratio.py --report     per-crate table, worst first, and the total
  comment_ratio.py --write      rewrite the baseline from the tree
  comment_ratio.py --per-file [PATH...]
                                files above the target, worst first (files under MIN_LINES lines
                                skipped); with paths, only those files, and exit 1 if any is above
                                the target: "CLEAN FIRST" is per file, not per crate
  comment_ratio.py --self-test  canaries on a fixture tree
"""

import contextlib
import io
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = azos_tools.ROOT
BASELINE = "tools/lint/comment_ratio.tsv"
SCOPE = ("crates/", "kernel/", "arch/", "userspace/")
PRUNE = {"target", "third_party"}
# Compiled inside relibc's own package, so no Cargo.toml of its own (as in unsafe_budget.py).
EXTRA_CRATES = ("userspace/lib/relibc-azos/overlay",)
TARGET_PERMILLE = 150
KINDS = ("doc", "inner", "plain")
MIN_LINES = 40


def classify(text):
    """(lines, {kind: count}) of one file's text."""
    n = {k: 0 for k in KINDS}
    lines = text.splitlines()
    in_block = False
    for line in lines:
        s = line.lstrip()
        if in_block:
            n["plain"] += 1
            if "*/" in s:
                in_block = False
            continue
        if s.startswith("//!"):
            n["inner"] += 1
        elif s.startswith("///") and not s.startswith("////"):
            n["doc"] += 1
        elif s.startswith("//"):
            n["plain"] += 1
        elif s.startswith("/*"):
            n["plain"] += 1
            in_block = "*/" not in s[2:]
    return len(lines), n


def tracked_rs(root):
    out = subprocess.run(["git", "-C", root, "ls-files", "-z", "--", "*.rs"],
                         check=True, capture_output=True).stdout.decode("utf-8", "replace")
    files = []
    for rel in sorted(p for p in out.split("\0") if p.endswith(".rs")):
        if not rel.startswith(SCOPE) or not os.path.isfile(os.path.join(root, rel)):
            continue
        if any(d in PRUNE or d.startswith(".") for d in rel.split("/")[:-1]):
            continue
        files.append(rel)
    return files


def crate_of(root, rel, cache):
    """The nearest Cargo.toml's directory, an EXTRA_CRATES tree, or (no crate) the file's own directory."""
    start = os.path.dirname(rel)
    if start not in cache:
        d = start
        while d and not (os.path.isfile(os.path.join(root, d, "Cargo.toml")) or d in EXTRA_CRATES):
            d = os.path.dirname(d)
        cache[start] = d or start
    return cache[start]


def file_rows(root, files):
    """{file: {"lines": n, "doc": n, "inner": n, "plain": n}}"""
    rows = {}
    for rel in files:
        with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as f:
            total, n = classify(f.read())
        rows[rel] = {"lines": total, **n}
    return rows


def scan(root):
    """{crate: {"lines": n, "doc": n, "inner": n, "plain": n}}"""
    rows, cache = {}, {}
    for rel, r in file_rows(root, tracked_rs(root)).items():
        row = rows.setdefault(crate_of(root, rel, cache), {"lines": 0, **{k: 0 for k in KINDS}})
        for k in r:
            row[k] += r[k]
    return rows


def permille(row):
    return round(1000 * sum(row[k] for k in KINDS) / row["lines"]) if row["lines"] else 0


def read_baseline(path):
    base = {}
    if not os.path.isfile(path):
        return base
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.startswith("#") or not line.strip():
                continue
            c, lines, doc, inner, plain = line.rstrip("\n").split("\t")[:5]
            base[c] = {"lines": int(lines), "doc": int(doc), "inner": int(inner), "plain": int(plain)}
    return base


def write_baseline(path, rows):
    with open(path, "w", encoding="utf-8") as f:
        f.write("# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only\n"
                "# SPDX-FileCopyrightText: 2026 Fernando Rodriguez\n"
                "# Comment ratio baseline (tools/lint/comment_ratio.py): per crate, all lines and the\n"
                "# `///`, `//!` and `//` lines. A crate may not rise above both this and the\n"
                "# %d per mille target; `--write` records a drop in the same commit.\n"
                "# crate\tlines\tdoc\tinner\tplain\tpermille\n" % TARGET_PERMILLE)
        for c in sorted(rows):
            r = rows[c]
            f.write("%s\t%d\t%d\t%d\t%d\t%d\n" % (c, r["lines"], r["doc"], r["inner"], r["plain"], permille(r)))


def compare(base, cur):
    """(failures, drops): lines to print."""
    fails, drops = [], []
    for c in sorted(cur):
        now = permille(cur[c])
        if c not in base:
            if now > TARGET_PERMILLE:
                fails.append("comment_ratio: new crate %s is at %.1f %%, above the %.1f %% target"
                             % (c, now / 10, TARGET_PERMILLE / 10))
            continue
        was = permille(base[c])
        if now > max(was, TARGET_PERMILLE):
            fails.append("comment_ratio: %s rose from %.1f %% to %.1f %% (target %.1f %%): fewer comments, "
                         "or the reason in the commit and --write" % (c, was / 10, now / 10, TARGET_PERMILLE / 10))
        elif now < was:
            drops.append("comment_ratio: %s dropped from %.1f %% to %.1f %%: --write records it"
                         % (c, was / 10, now / 10))
    return fails, drops


def totals(rows):
    t = {"lines": 0, **{k: 0 for k in KINDS}}
    for r in rows.values():
        for k in t:
            t[k] += r[k]
    return t


def pct(n, d):
    return 100.0 * n / d if d else 0.0


def report(root):
    rows = scan(root)
    print("%-44s %7s %6s %6s %6s %6s" % ("crate", "lines", "///", "//!", "//", "ratio"))
    for c in sorted(rows, key=lambda c: (-permille(rows[c]), c)):
        r = rows[c]
        print("%-44s %7d %6d %6d %6d %5.1f%%" % (c, r["lines"], r["doc"], r["inner"], r["plain"], permille(r) / 10))
    t = totals(rows)
    over = sum(1 for r in rows.values() if permille(r) > TARGET_PERMILLE)
    print("total: %d lines, comments %.1f %% (/// %.1f, //! %.1f, // %.1f); target %.1f %%, %d of %d crates above it"
          % (t["lines"], pct(sum(t[k] for k in KINDS), t["lines"]), pct(t["doc"], t["lines"]),
             pct(t["inner"], t["lines"]), pct(t["plain"], t["lines"]), TARGET_PERMILLE / 10, over, len(rows)))
    return 0


def per_file(root, paths):
    """Print the files above the target, worst first; with paths, exit 1 if any of them is above it."""
    files = [p for p in tracked_rs(root) if not paths or p in paths]
    rows = file_rows(root, files)
    over = sorted((p for p, r in rows.items() if permille(r) > TARGET_PERMILLE and (paths or r["lines"] >= MIN_LINES)),
                  key=lambda p: (-permille(rows[p]), p))
    for p in over:
        r = rows[p]
        print("%-70s %6d %5.1f%%" % (p, r["lines"], permille(r) / 10))
    print("comment_ratio: %d of %d files above the %.1f %% target" % (len(over), len(rows), TARGET_PERMILLE / 10))
    return 1 if over and paths else 0


def check(root):
    rows = scan(root)
    fails, drops = compare(read_baseline(os.path.join(root, BASELINE)), rows)
    for line in fails + drops:
        print(line)
    t = totals(rows)
    print("comment_ratio: %.1f %% of %d lines are comments; target %.1f %% per crate"
          % (pct(sum(t[k] for k in KINDS), t["lines"]), t["lines"], TARGET_PERMILLE / 10))
    return 1 if fails else 0


def self_test():
    bad = []

    def expect(what, ok):
        if not ok:
            bad.append(what)
    lines, n = classify("//! a\n/// b\n//// c\n// d\n/* e\n f */\nfn x() {} // g\n\n")
    expect("classify", (lines, n) == (8, {"doc": 1, "inner": 1, "plain": 4}))
    with tempfile.TemporaryDirectory() as d:
        def put(rel, text):
            p = os.path.join(d, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as f:
                f.write(text)
        put("crates/a/Cargo.toml", "")
        put("crates/a/src/lib.rs", "/// one\nfn a() {}\n" + "fn b() {}\n" * 8)
        put("crates/a/src/deep/m.rs", "fn c() {}\n" * 10)
        put("crates/b/Cargo.toml", "")
        put("crates/b/src/lib.rs", "fn d() {}\n" * 10)
        put("third_party/x/Cargo.toml", "")
        put("third_party/x/lib.rs", "// all comment\n")
        subprocess.run(["git", "init", "-q", d], check=True)
        subprocess.run(["git", "-C", d, "add", "-A"], check=True)
        rows = scan(d)
        expect("crate of a nested module", rows.get("crates/a", {}).get("lines") == 20)
        expect("third_party counted", "third_party/x" not in rows)
        expect("ratio", permille(rows["crates/a"]) == 50)
        base = {c: dict(r) for c, r in rows.items()}
        expect("clean tree fails", compare(base, rows)[0] == [])
        put("crates/b/src/lib.rs", "// x\n" + "fn d() {}\n" * 10)
        subprocess.run(["git", "-C", d, "add", "-A"], check=True)
        expect("rise under the target fails", compare(base, scan(d))[0] == [])
        put("crates/b/src/lib.rs", "// x\n" * 4 + "fn d() {}\n" * 6)
        subprocess.run(["git", "-C", d, "add", "-A"], check=True)
        expect("canary: a rise above the target passes", len(compare(base, scan(d))[0]) == 1)
        hot = {"crates/a": {"lines": 10, "doc": 5, "inner": 0, "plain": 0}}
        cur = {"crates/a": {"lines": 10, "doc": 4, "inner": 0, "plain": 0}}
        f, dr = compare(hot, cur)
        expect("a drop fails or goes unreported", f == [] and len(dr) == 1)
        expect("canary: a rise from 40 % passes", len(compare(cur, hot)[0]) == 1)
        expect("canary: a new crate above the target passes", len(compare({}, hot)[0]) == 1)
        put("crates/b/src/lib.rs", "// x\n" * 4 + "fn d() {}\n" * 6)
        subprocess.run(["git", "-C", d, "add", "-A"], check=True)
        with contextlib.redirect_stdout(io.StringIO()):
            hot_named = per_file(d, ["crates/b/src/lib.rs"])
            clean_named = per_file(d, ["crates/a/src/deep/m.rs"])
            report_only = per_file(d, [])
        expect("per-file: a hot file named fails", hot_named == 1)
        expect("per-file: a clean file named passes", clean_named == 0)
        expect("per-file: no paths only reports", report_only == 0)
        path = os.path.join(d, "base.tsv")
        write_baseline(path, rows)
        expect("baseline round trip", read_baseline(path) == {c: dict(r) for c, r in rows.items()})
    for b in bad:
        print("comment_ratio self-test: FAIL " + b)
    if not bad:
        print("comment_ratio self-test: ok")
    return 1 if bad else 0


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    if argv == ["--report"]:
        return report(ROOT)
    if argv[:1] == ["--per-file"]:
        return per_file(ROOT, argv[1:])
    if argv == ["--write"]:
        write_baseline(os.path.join(ROOT, BASELINE), scan(ROOT))
        return 0
    if argv:
        print(__doc__)
        return 2
    return check(ROOT)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
