#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Test function names stay short: at most MAX_WORDS words and MAX_CHARS characters.

A test is a `fn` under `#[test]` or `#[azos::test]` in a tracked .rs file
(third_party/ and target/ skipped). tools/lint/test_names.tsv holds, per
file, how many of its tests are over the limit today. The check fails when a
file has more than its line says (a new file: more than none), so a new long
name fails while the old ones wait for tools/dev/rename_tests.py.

  test_names.py              check the tree against the baseline
  test_names.py --report     count of tests over the limit, worst files first
  test_names.py --write      rewrite the baseline from the tree
  test_names.py --self-test  canaries on fixtures
"""

import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = azos_tools.ROOT
BASELINE = "tools/lint/test_names.tsv"
MAX_WORDS = 5
MAX_CHARS = 40
PRUNE = {"target", "third_party"}
TEST_ATTR = re.compile(r"^\s*#\[(?:azos::)?test\]")
OTHER_ATTR = re.compile(r"^\s*#!?\[|^\s*//|^\s*$")
FN_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)")


def too_long(name):
    return len(name) > MAX_CHARS or len(name.split("_")) > MAX_WORDS


def tests_in(text):
    """[(line number, name)] of the test functions in a file's text."""
    out, pending = [], False
    for i, line in enumerate(text.splitlines(), 1):
        if TEST_ATTR.match(line):
            pending = True
            m = FN_RE.match(line.split("]", 1)[1]) if "]" in line else None
            if m:
                out.append((i, m.group(1)))
                pending = False
            continue
        if pending:
            m = FN_RE.match(line)
            if m:
                out.append((i, m.group(1)))
                pending = False
            elif not OTHER_ATTR.match(line):
                pending = False
    return out


def tracked_rs(root):
    out = subprocess.run(["git", "-C", root, "ls-files", "-z", "--", "*.rs"],
                         check=True, capture_output=True).stdout.decode("utf-8", "replace")
    return sorted(p for p in out.split("\0")
                  if p.endswith(".rs") and not any(d in PRUNE or d.startswith(".") for d in p.split("/")[:-1])
                  and os.path.isfile(os.path.join(root, p)))


def scan(root, paths=None):
    """{file: [(line, name)]} of every test, for the tracked files (under `paths` when given)."""
    out = {}
    for rel in tracked_rs(root):
        if paths and not any(rel == p or rel.startswith(p.rstrip("/") + "/") for p in paths):
            continue
        with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as f:
            t = tests_in(f.read())
        if t:
            out[rel] = t
    return out


def long_counts(tests):
    return {f: sum(1 for _, n in ts if too_long(n)) for f, ts in tests.items() if any(too_long(n) for _, n in ts)}


def read_baseline(path):
    base = {}
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                if line.strip() and not line.startswith("#"):
                    f, n = line.rstrip("\n").split("\t")[:2]
                    base[f] = int(n)
    return base


def write_baseline(path, counts):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only\n"
                 "# SPDX-FileCopyrightText: 2026 Fernando Rodriguez\n"
                 "# Tests over the name limit (tools/lint/test_names.py: %d words, %d characters)\n"
                 "# per file. A file may not have more; tools/dev/rename_tests.py shortens them\n"
                 "# and `test_names.py --write` records the drop in the same commit.\n"
                 "# file\tover\n" % (MAX_WORDS, MAX_CHARS))
        for f in sorted(counts):
            fh.write("%s\t%d\n" % (f, counts[f]))


def compare(base, tests):
    fails, drops = [], []
    counts = long_counts(tests)
    for f in sorted(set(counts) | set(base)):
        now, was = counts.get(f, 0), base.get(f, 0)
        if now > was:
            names = [n for _, n in tests[f] if too_long(n)]
            fails.append("test_names: %s has %d tests over %d words or %d characters (baseline %d): %s"
                         % (f, now, MAX_WORDS, MAX_CHARS, was, " ".join(names[-(now - was):] if was else names)))
        elif now < was:
            drops.append("test_names: %s has %d over the limit, baseline %d: --write records it" % (f, now, was))
    return fails, drops


def check(root):
    tests = scan(root)
    fails, drops = compare(read_baseline(os.path.join(root, BASELINE)), tests)
    for line in fails + drops:
        print(line)
    total = sum(len(t) for t in tests.values())
    print("test_names: %d of %d tests are over the limit" % (sum(long_counts(tests).values()), total))
    return 1 if fails else 0


def report(root):
    tests = scan(root)
    counts = long_counts(tests)
    for f in sorted(counts, key=lambda f: (-counts[f], f)):
        print("%5d  %s" % (counts[f], f))
    total = sum(len(t) for t in tests.values())
    over60 = sum(1 for ts in tests.values() for _, n in ts if len(n) > 60)
    print("total: %d tests, %d over %d words or %d characters, %d over 60 characters"
          % (total, sum(counts.values()), MAX_WORDS, MAX_CHARS, over60))
    return 0


def self_test():
    bad = []

    def expect(what, ok):
        if not ok:
            bad.append(what)
    src = ("#[test]\nfn short_name() {}\n#[test]\n#[should_panic]\n// why\nfn a_very_long_name_that_says_too_much() {}\n"
           "#[azos::test]\npub fn azos_style() {}\nfn not_a_test_with_a_very_long_name_indeed() {}\n"
           "#[test] fn same_line() {}\n")
    got = tests_in(src)
    expect("scan %r" % got, [n for _, n in got] == ["short_name", "a_very_long_name_that_says_too_much",
                                                    "azos_style", "same_line"])
    expect("limit", too_long("a_b_c_d_e_f") and not too_long("a_b_c_d_e") and too_long("x" * 41))
    tests = {"a.rs": got}
    expect("a clean baseline fails", compare(long_counts(tests), tests)[0] == [])
    grown = {"a.rs": got + [(20, "another_far_too_long_test_name_here")]}
    expect("canary: a new long name in a file passes", len(compare(long_counts(tests), grown)[0]) == 1)
    expect("canary: a long name in a new file passes", len(compare({}, tests)[0]) == 1)
    expect("a drop fails", compare({"a.rs": 2}, tests)[0] == [] and len(compare({"a.rs": 2}, tests)[1]) == 1)
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "b.tsv")
        write_baseline(p, {"x/y.rs": 3})
        expect("baseline round trip", read_baseline(p) == {"x/y.rs": 3})
    for b in bad:
        print("test_names self-test: FAIL " + b)
    if not bad:
        print("test_names self-test: ok")
    return 1 if bad else 0


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    if argv == ["--report"]:
        return report(ROOT)
    if argv == ["--write"]:
        write_baseline(os.path.join(ROOT, BASELINE), long_counts(scan(ROOT)))
        return 0
    if argv:
        print(__doc__)
        return 2
    return check(ROOT)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
