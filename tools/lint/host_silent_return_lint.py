#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Lint: a host test never returns early without saying why.

A test of tests/host (and of the sources a suite takes in with `#[path]`) that leaves its body with a bare
`if COND { return; }` or `let PAT = EXPR else { return };`, whatever COND or EXPR is, passes having checked
nothing, and a mutant of what it guards survives. The early return says what it needs instead:
`host_needs!(on, "CONFIG_X=y")` (tests/host/host_skip.rs) for an option, `host_lacks_tool!("tool")`
(tests/host/host_tool.rs) for a program of the host, or a `#[cfg(feature = ..)]` on the test. A `let .. else
{ return }` on a helper whose body says one of the two is told. An early return that checks the case first
(`if !ON { assert!(..); return; }`) is a test of that case, not a silent one. Comments are removed first.
Files of tools/test/host_skips.py BARE_OWED are another block's and are not reported.

  host_silent_return_lint.py [--self-test]
"""
import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import codestrip  # noqa: E402
import host_skips  # noqa: E402

ROOT = azos_tools.ROOT
PRINTS = r"(?:e?print(?:ln)?!\([^;]*\);\s*)?"
SILENT_IF = r"^%s    if ([^{};]*)\{\s*" + PRINTS + r"return;?\s*\}(?!\s*else)"
SILENT_LET = r"^%s    let [^;{}]*?\belse\s*\{\s*" + PRINTS + r"return;?\s*\}"
TELLS = re.compile(r"\bhost_(?:needs|lacks_tool)!\s*\(")
CALL = re.compile(r"\b(\w+)\s*\(")


def body_of(src, at):
    """The text of the block that opens at the first `{` from `at`, braces matched."""
    start = src.find("{", at)
    depth = 0
    for i in range(start, len(src) if start >= 0 else 0):
        depth += {"{": 1, "}": -1}.get(src[i], 0)
        if depth == 0:
            return src[start:i + 1]
    return src[start:] if start >= 0 else ""


def told_helpers(srcs):
    """Names of the functions of `srcs` (comment-free texts) whose body says why it gives nothing back."""
    return {m.group(2) for src in srcs for m in host_skips.FN_RE.finditer(src) if TELLS.search(body_of(src, m.end()))}


def scan(src, told):
    """[(offset, test, what)] of the silent early returns of the tests of `src`, comment-free."""
    found = []
    for name, ind, a, b in host_skips.tests_of(src):
        body = src[a:b]
        found += [(a + m.start(), name, "if " + " ".join(m.group(1).split()))
                  for m in re.finditer(SILENT_IF % re.escape(ind), body, re.M)]
        for m in re.finditer(SILENT_LET % re.escape(ind), body, re.M):
            if not told & set(CALL.findall(m.group(0))):
                found.append((a + m.start(), name, "let .. else"))
    return found


def sites(root=ROOT):
    """Sorted [(file, line, test, what)] of the silent early returns of every host suite."""
    base = os.path.join(root, "tests/host")
    out, done = set(), set()
    tests = 0
    for suite in sorted(os.listdir(base)):
        if not os.path.isdir(os.path.join(base, suite)):
            continue
        files = host_skips.suite_files(root, suite)
        srcs = {}
        for p in files:
            with open(p, encoding="utf-8", errors="replace") as f:
                srcs[p] = codestrip.strip_c(f.read())
        told = told_helpers(srcs.values())
        for p, src in srcs.items():
            if p in done:
                continue
            done.add(p)
            tests += sum(1 for _ in host_skips.tests_of(src))
            rel = os.path.relpath(p, os.path.realpath(root))
            out |= {(rel, src.count("\n", 0, at) + 1, t, what) for at, t, what in scan(src, told)}
    return sorted(out), tests


def report(found, owed):
    lines = ["%s:%d %s: returns early and says nothing (%s): host_needs!, host_lacks_tool! or a cfg of its feature"
             % s for s in found if s[0] not in owed]
    lines += ["%s has no silent early return left: drop it from tools/test/host_skips.py BARE_OWED" % f
              for f in sorted(owed) if not any(s[0] == f for s in found)]
    return lines


SUITE = """
fn tells() -> Option<u8> { host_lacks_tool!("swtpm", None); }
fn quiet() -> Option<u8> { None }
#[test]
fn a() {
    if !azos_limits::X { return; }
}
#[test]
fn b() {
    if retries == 0 {
        return; // nothing to retry
    }
}
#[test]
fn c() {
    let Some(x) = quiet() else { return };
}
#[test]
fn d() {
    if !held_read_fits("d") { eprintln!("skip"); return; }
}
#[test]
fn e() {
    if !topo.has(a)
        || topo.lacks(b)
    {
        return;
    }
}
#[test]
fn ok_needs() {
    host_needs!(azos_limits::X, "CONFIG_X=y");
}
#[test]
fn ok_helper() {
    let Some(sw) = tells() else { return };
}
#[test]
fn ok_checked() {
    if !ON {
        assert!(row.is_none());
        return;
    }
}
#[test]
fn ok_comment() {
    // if !X { return; }
    /* let Some(y) = z else { return }; */
}
#[test]
fn ok_nested() {
    for x in xs {
        if x == 0 { return; }
    }
    let f = || { if q { return; } };
}
#[test]
fn ok_else() {
    if a { return; } else { check(); }
}
"""
WANT = {"a", "b", "c", "d", "e"}


def self_test():
    bad = []
    with tempfile.TemporaryDirectory() as root:
        os.makedirs(os.path.join(root, "tests/host/s/src"))
        with open(os.path.join(root, "tests/host/s/src/lib.rs"), "w") as f:
            f.write(SUITE)
        found, tests = sites(root)
        got = {t for _, _, t, _ in found}
        bad += ["%s is not reported" % t for t in sorted(WANT - got)]
        bad += ["%s is reported" % t for t in sorted(got - WANT)]
        if tests != 11:
            bad.append("%d tests seen, 11 written" % tests)
        lines = report(found, {"tests/host/s/src/lib.rs": "x"})
        if lines:
            bad.append("an owed file is reported: %s" % lines[0])
        if not report([], {"tests/host/s/src/lib.rs": "x"}):
            bad.append("an owed file with nothing left is not reported")
    for line in bad:
        print("self-test: " + line)
    return 1 if bad else 0


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    if argv:
        print(__doc__)
        return 2
    found, tests = sites()
    if not tests:
        print("host_silent_return_lint.py: no host test found: the layout it reads changed")
        return 1
    lines = report(found, host_skips.BARE_OWED)
    for line in lines:
        print(line)
    return 1 if lines else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
