#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Test function names stay short: at most MAX_WORDS words and MAX_CHARS characters.

A test is a `fn` under `#[test]` or `#[azos::test]` in a tracked .rs file
(third_party/ and target/ skipped).

Diff mode (a branch): the base is --base REV, else $GATE_BASE, else
`git merge-base main HEAD`. Each .rs file the working tree changes against the
base fails when it gains an over-long name, wherever the tree stood before. The
over-long names the changed files lose form one pool, so a test moved between
changed files (a split, a renamed file) is not new; a rename to another long
name is. The baseline is not read; nothing is printed when nothing fails.

Full mode (main: no merge base, or HEAD is the base): tools/lint/test_names.tsv
holds, per file, how many of its tests are over the limit; a file with more
than its line fails (a new file: more than none) while the old ones wait for
tools/dev/rename_tests.py.

  test_names.py [--base REV]  check the tree (diff or full mode)
  test_names.py --report      count of tests over the limit, worst files first
  test_names.py --write       rewrite the baseline from the tree
  test_names.py --self-test   canaries on fixtures and a throwaway git repo
"""

import collections
import contextlib
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import area_tables  # noqa: E402

ROOT = azos_tools.ROOT
BASELINE = "tools/lint/test_names.tsv"
MAX_WORDS = 5
MAX_CHARS = 40
SHOWN = 6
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


def long_names(text):
    return [n for _, n in tests_in(text) if too_long(n)]


def git(root, *args, inp=None):
    return subprocess.run(["git", "-C", root, *args], check=True, capture_output=True, input=inp).stdout


def scanned(path):
    return path.endswith(".rs") and not any(d in PRUNE or d.startswith(".") for d in path.split("/")[:-1])


def tracked_rs(root):
    out = git(root, "ls-files", "-z", "--", "*.rs").decode("utf-8", "replace")
    return sorted(p for p in out.split("\0") if scanned(p) and os.path.isfile(os.path.join(root, p)))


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
    for line in area_tables.lines(path):
        if line.strip() and not line.startswith("#"):
            f, n = line.rstrip("\n").split("\t")[:2]
            base[f] = int(n)
    return base


def write_baseline(path, counts):
    header = ("# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only\n"
                 "# SPDX-FileCopyrightText: 2026 Fernando Rodriguez\n"
                 "# Tests over the name limit (tools/lint/test_names.py: %d words, %d characters)\n"
                 "# per file. A file may not have more; tools/dev/rename_tests.py shortens them\n"
                 "# and `test_names.py --write` records the drop in the same commit.\n"
                 "# file\tover\n" % (MAX_WORDS, MAX_CHARS))
    area_tables.write(path, header, (f"{f}\t{counts[f]}\n" for f in sorted(counts)))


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


def full_check(root):
    tests = scan(root)
    fails, drops = compare(read_baseline(os.path.join(root, BASELINE)), tests)
    total = sum(len(t) for t in tests.values())
    summary = "test_names: %d of %d tests are over the limit" % (sum(long_counts(tests).values()), total)
    return (1 if fails else 0), fails + drops + [summary]


def diff_base(root, rev=None):
    """The commit diff mode compares against, or None for full mode. A --base or $GATE_BASE that is no commit raises."""
    rev = rev or os.environ.get("GATE_BASE")
    try:
        head = git(root, "rev-parse", "--verify", "-q", "HEAD^{commit}").decode().strip()
    except subprocess.CalledProcessError:
        return None
    if rev:
        try:
            base = git(root, "rev-parse", "--verify", "-q", rev + "^{commit}").decode().strip()
        except subprocess.CalledProcessError:
            raise ValueError("test_names: base %s is no commit" % rev)
    else:
        try:
            base = git(root, "merge-base", "main", "HEAD").decode().strip()
        except subprocess.CalledProcessError:
            return None
    return None if base == head else base


def base_texts(root, base, paths):
    """{path: text at base}, '' when the base has no such blob; one `git cat-file --batch` for all."""
    out = git(root, "cat-file", "--batch", inp="".join("%s:%s\n" % (base, p) for p in paths).encode())
    texts, i = {}, 0
    for p in paths:
        j = out.index(b"\n", i)
        head = out[i:j].split()
        texts[p], i = "", j + 1
        if len(head) == 3 and head[2].isdigit():
            size = int(head[2])
            if head[1] == b"blob":
                texts[p] = out[i:i + size].decode("utf-8", "replace")
            i += size + 1
    return texts


def diff_check(root, base):
    out = git(root, "diff", "--name-only", "--no-renames", "-z", base, "--", "*.rs").decode("utf-8", "replace")
    files = sorted(p for p in set(out.split("\0")) if scanned(p))
    was = base_texts(root, base, files) if files else {}
    now, then = {}, {}
    for f in files:
        p = os.path.join(root, f)
        if os.path.isfile(p):
            with open(p, encoding="utf-8", errors="replace") as fh:
                now[f] = long_names(fh.read())
        else:
            now[f] = []
        then[f] = collections.Counter(long_names(was[f]))
    pool = collections.Counter()
    for f in files:
        pool += then[f] - collections.Counter(now[f])
    lines = []
    for f in files:
        added, new = collections.Counter(now[f]) - then[f], []
        for n in now[f]:
            if added[n] <= 0:
                continue
            added[n] -= 1
            if pool[n] > 0:
                pool[n] -= 1
            else:
                new.append(n)
        if new:
            more = " (+%d more)" % (len(new) - SHOWN) if len(new) > SHOWN else ""
            lines.append("test_names: %s adds %d tests over %d words or %d characters: %s%s"
                         % (f, len(new), MAX_WORDS, MAX_CHARS, " ".join(new[:SHOWN]), more))
    return (1 if lines else 0), lines


def lint(root, rev=None):
    base = diff_base(root, rev)
    return full_check(root) if base is None else diff_check(root, base)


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


@contextlib.contextmanager
def isolated_git():
    """os.environ for a throwaway repo: no user or system config, no outer GIT_* or GATE_BASE."""
    saved = dict(os.environ)
    for k in list(os.environ):
        if k.startswith("GIT_") or k == "GATE_BASE":
            del os.environ[k]
    os.environ.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_AUTHOR_NAME="t",
                      GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t")
    try:
        yield
    finally:
        os.environ.clear()
        os.environ.update(saved)


def repo_self_test(expect):
    long_ = ["a_long_test_name_number_%d_here" % i for i in range(9)]

    def rs(*names):
        return "".join("#[test]\nfn %s() {}\n" % n for n in names)

    def put(d, files):
        for p, text in files.items():
            if text is None:
                git(d, "rm", "-q", p)
                continue
            path = os.path.join(d, p)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)

    def tsv(counts):
        return "".join("%s\t%d\n" % kv for kv in sorted(counts.items()))

    def adds(f, name):
        return ["test_names: %s adds 1 tests over 5 words or 40 characters: %s" % (f, name)]

    with isolated_git(), tempfile.TemporaryDirectory() as d:
        git(d, "init", "-q")
        git(d, "symbolic-ref", "HEAD", "refs/heads/main")
        git(d, "config", "commit.gpgsign", "false")
        red = {"a.rs": rs(long_[0], long_[1], "short_a"), "z.rs": rs("short_z"), "m.rs": rs(long_[2])}
        red.update({"%s.rs" % c: rs(long_[3 + i]) for i, c in enumerate("bcdef")})
        put(d, red)
        put(d, {BASELINE: tsv({"a.rs": 1, "m.rs": 1})})
        git(d, "add", "-A")
        git(d, "commit", "-q", "-m", "main")

        def branch(name, files, commit=True):
            git(d, "checkout", "-q", "-f", "-B", name, "main")
            git(d, "clean", "-qfd")
            put(d, files)
            if commit:
                git(d, "add", "-A")
                git(d, "commit", "-q", "--allow-empty", "-m", name)
            return lint(d)

        rc, out = branch("main", {}, commit=False)
        expect("full mode on main reports its 6 reds, exit 1: %r" % out, rc == 1 and len(out) == 7
               and sum("(baseline" in l for l in out) == 6 and out[-1] == "test_names: 8 of 10 tests are over the limit")
        expect("pass: no test change", branch("a", {"z.rs": rs("short_z") + "fn helper() {}\n", "README": "x\n"})
               == (0, []))
        expect("pass: rename a main red to short", branch("b", {"a.rs": rs("short_b", long_[1], "short_a"),
                                                                BASELINE: tsv({"m.rs": 1})}) == (0, []))
        expect("canary: a long test in a red file fails",
               branch("c1", {"a.rs": red["a.rs"] + rs(long_[8])}) == (1, adds("a.rs", long_[8])))
        expect("canary: a long test in a late file fails, named",
               branch("c2", {"z.rs": rs("short_z", long_[8])}) == (1, adds("z.rs", long_[8])))
        expect("canary: long tests in a new file fail, on one capped line", branch("d", {"new/n.rs": rs(*long_)}) == (
            1, ["test_names: new/n.rs adds 9 tests over 5 words or 40 characters: %s (+3 more)" % " ".join(long_[:6])]))
        expect("pass: a long test moved to another file", branch("e", {"a.rs": rs(long_[1], "short_a"),
                                                                        "b.rs": rs(long_[3], long_[0])}) == (0, []))
        expect("canary: a rename to another long name fails",
               branch("f", {"a.rs": rs(long_[8], long_[1], "short_a")}) == (1, adds("a.rs", long_[8])))
        expect("pass: a file with long tests deleted", branch("g", {"b.rs": None}) == (0, []))
        git(d, "checkout", "-q", "-f", "-B", "i", "main")
        git(d, "mv", "c.rs", "y.rs")
        git(d, "commit", "-q", "-m", "i")
        expect("pass: a file with long tests renamed", lint(d) == (0, []))
        put(d, {"z.rs": rs(long_[8])})
        expect("canary: an uncommitted long test fails", lint(d) == (1, adds("z.rs", long_[8])))
        branch("j", {"z.rs": rs(long_[8])})
        os.environ["GATE_BASE"] = git(d, "rev-parse", "HEAD").decode().strip()
        expect("GATE_BASE at HEAD is full mode", any("(baseline" in l for l in lint(d)[1]))
        expect("--base wins over GATE_BASE", lint(d, "main") == (1, adds("z.rs", long_[8])))
        os.environ["GATE_BASE"] = "main"
        expect("GATE_BASE is read", lint(d) == (1, adds("z.rs", long_[8])))
        del os.environ["GATE_BASE"]
        try:
            lint(d, "no-such-rev")
            expect("a --base that is no commit raises", False)
        except ValueError:
            pass
        git(d, "checkout", "-q", "--orphan", "o")
        git(d, "commit", "-q", "-m", "o")
        expect("no merge base is full mode", lint(d)[0] == 1)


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
    repo_self_test(expect)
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
    if argv and (len(argv) != 2 or argv[0] != "--base"):
        print(__doc__)
        return 2
    try:
        rc, lines = lint(ROOT, argv[1] if argv else None)
    except ValueError as e:
        print(e)
        return 2
    for line in lines:
        print(line)
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
