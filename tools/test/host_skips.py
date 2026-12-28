#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Host tests that return early: what each needs, and whether the configuration a suite builds with gives it.

`host_needs!(on, "CONFIG_X=y[+CONFIG_Y=n]")` (tests/host/host_skip.rs) says why a test returned. A bare
`if !CONST { return; }` or `let Some(x) = .. else { return };` in the body of a test says nothing and passes.
Read by tools/gate/gate_rows.py (--check-skips) and tools/test/mutate.py (--check).

A gate row that sets options and names a test runs what the suites' configuration does not (ROWS below).

  host_skips.py            the tests the suites' configuration (tools/test/host_env.sh) does not run, with their needs
  host_skips.py --bare     the bare early returns, file:line test
"""
import os
import re
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../.."))
COMMENT_RE = re.compile(r"^[ \t]*//[^\n]*", re.M)
PATH_MOD_RE = re.compile(r'#\[path = "([^"]+)"\]\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))? )?mod \w+;')
MOD_RE = re.compile(r"^[ \t]*(?:pub(?:\([^)]*\))? )?mod (\w+);", re.M)
FN_RE = re.compile(r"^([ \t]*)(?:pub(?:\([^)]*\))? )?(?:unsafe )?fn (\w+)", re.M)
NEEDS_RE = re.compile(r'host_needs!\([^;]*?,\s*"(CONFIG_[^"]+)"\s*,?\s*\)')
PRINTS = r"(?:e?print(?:ln)?!\([^;]*\);\s*)?"
IF_RE = r"^%s    if ([^{}\n]*(?:\n[^{}\n]*)?)\{\s*" + PRINTS + r"return;?\s*\}"
LET_RE = r"^%s    let [^;{}]*\belse\s*\{\s*" + PRINTS + r"return;?\s*\}"
CONST_RE = re.compile(r"\b[A-Z][A-Z0-9_]{1,}\b")
# Files whose bare early returns another block converts; an entry whose file has none left fails
# (tools/gate/gate_rows.py --check-skips, tools/lint/host_silent_return_lint.py).
BARE_OWED = {"tests/host/syscall-tests/src/motor_guards.rs": "the motor block"}
CALL_RE = re.compile(r"!?\w+\(\)")


def read(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read()


def suite_files(root, suite):
    """The sources whose tests `suite` runs: its own, and what they take in with `#[path]` and `mod`. Its shims are other crates."""
    base = os.path.join(root, "tests/host", suite)
    todo, seen = [], set()
    for d, ds, fs in os.walk(base):
        ds[:] = [x for x in ds if x not in ("target", "shims")]
        todo += [os.path.join(d, f) for f in fs if f.endswith(".rs")]
    while todo:
        p = os.path.realpath(todo.pop())
        if p in seen or not os.path.isfile(p):
            continue
        seen.add(p)
        src, here = read(p), os.path.dirname(p)
        todo += [os.path.join(here, m) for m in PATH_MOD_RE.findall(src)]
        if not p.startswith(os.path.realpath(base) + os.sep):
            stem = os.path.splitext(p)[0]
            for m in MOD_RE.findall(src):
                todo += [os.path.join(b, m + s) for b in (here, stem) for s in (".rs", "/mod.rs")]
    return sorted(seen)


def tests_of(src):
    """(name, start, end) of each `#[test]` fn of `src`, comment lines blanked."""
    for m in FN_RE.finditer(src):
        head = src[max(0, m.start() - 600):m.start()]
        at = head.rfind("#[test]")
        if at < 0 or re.search(r"^\s*(?!#\[|#!\[)\S.*[;{}]\s*$", head[at + len("#[test]"):], re.M):
            continue
        end = src.find("\n" + m.group(1) + "}", m.start())
        yield m.group(2), m.group(1), m.start(), end if end >= 0 else len(src)


def scan(src):
    """([(test, lines needed)], [(offset, test, what it asks)]) of one file: its `host_needs!` and its bare early returns."""
    src = COMMENT_RE.sub(lambda m: " " * len(m.group(0)), src)
    needs, bare = [], []
    for name, ind, a, b in tests_of(src):
        body = src[a:b]
        needs += [(name, frozenset(m.group(1).split("+"))) for m in NEEDS_RE.finditer(body)]
        for m in re.finditer(IF_RE % re.escape(ind), body, re.M):
            if CONST_RE.search(m.group(1)) or CALL_RE.fullmatch(m.group(1).strip()):
                bare.append((a + m.start(), name, m.group(1)))
        bare += [(a + m.start(), name, "") for m in re.finditer(LET_RE % re.escape(ind), body, re.M)]
    return needs, bare


def module(rel, suite):
    """The path a test filter reads of the file `rel` of `suite`, up to the module: `m`, `crates::x::src::v::tests`."""
    rel = rel.removeprefix("tests/host/%s/" % suite).removeprefix("src/")
    return "::".join(x for x in rel[:-3].split("/") if x not in ("mod", "lib"))


def sites(root=ROOT):
    """([(suite, module path, test, lines needed)], sorted [(file, line, test, what it asks)] of the bare early returns)."""
    needs, bare, cache = [], set(), {}
    base = os.path.join(root, "tests/host")
    for suite in sorted(os.listdir(base)):
        if not os.path.isdir(os.path.join(base, suite)):
            continue
        for p in suite_files(root, suite):
            if p not in cache:
                src = read(p)
                n, b = scan(src)
                rel = os.path.relpath(p, os.path.realpath(root))
                cache[p] = module(rel, suite), n
                bare |= {(rel, src.count("\n", 0, at) + 1, t, asks) for at, t, asks in b}
            path, n = cache[p]
            needs += [(suite, path, t, lines) for t, lines in n]
    return needs, sorted(bare)


def cell(root=ROOT, preset=""):
    """The options set in the configuration a suite builds with, or in the one of `preset`."""
    env = dict(os.environ, HOST_ENV_LINES="", HOST_ENV_PRESET=preset)
    r = subprocess.run([os.path.join(root, "tools/test/host_env.sh"), "sh", "-c", 'cat "$KCONFIG_CONFIG"'], env=env,
                       capture_output=True, text=True)
    if r.returncode or not r.stdout:
        raise SystemExit("host_skips: %s" % (r.stderr.strip() or "host_env.sh gave no configuration"))
    return Cell(ln for ln in r.stdout.splitlines() if ln.startswith("CONFIG_"))


class Cell:
    def __init__(self, lines):
        self.lines = set(lines)
        self.set = {ln.partition("=")[0] for ln in self.lines}

    def lacks(self, need, over=()):
        """The lines of `need` this configuration does not have with the lines `over` set on it."""
        over_set = {ln.partition("=")[0] for ln in over}
        lines = {ln for ln in self.lines if ln.partition("=")[0] not in over_set} | set(over)
        return {n for n in need if n not in lines and not (n.endswith("=n") and n[:-2] not in self.set | over_set)}


def said_by_preset(args):
    """The options a preset_host_row says its preset gives, and the one it sets by hand."""
    lines = {args[3]} | set(args[5:6])
    return {"%s=n" % ln[2:-len(" is not set")] if ln.startswith("# CONFIG_") and ln.endswith(" is not set") else ln for ln in lines}


def on(symbol, value):
    return {"%s=%s" % (symbol, value)}


# Row function: (suite, options set, test filters) of a call's arguments, the label first.
ROWS = {
    "opt_host_row": lambda a: (a[1], set(a[2].split("+")), a[3].split()),
    "preset_host_row": lambda a: (a[1], said_by_preset(a), a[4].split()),
    "zpool_host_row": lambda a: ("syscall-tests", on("CONFIG_MM_RECLAIM_COMPRESS", "y"), a[1:]),
    "age_table_host_row": lambda a: ("syscall-tests", on("CONFIG_MM_RECLAIM_COMPRESS", "y"), ["age_table"]),
    "thp_host_row": lambda a: ("syscall-tests", on("CONFIG_MM_THP_RESV", "y"), ["thp_vmm"]),
    "anon_run_host_row": lambda a: ("syscall-tests", on("CONFIG_MM_ANON_RUNS", "y"), ["anon_runs"]),
    "lazy_host_row": lambda a: ((a[3:] or ["topology-tests"])[0], on("CONFIG_LAZY_START", a[1]), [a[2]]),
    "suspend_host_row": lambda a: (a[2], on("CONFIG_SUSPEND_FREEZER", a[1]), [a[3]]),
    "pi_names_off_row": lambda a: ("sync-tests", on("CONFIG_FUTEX_PI", "n"), ["with_futex_pi_off"]),
}


def row_runs(fn, args):
    """(suite, options set, test filters) of the gate row `fn args`; None when it sets none or its suite or filters are variables."""
    try:
        suite, lines, filters = ROWS[fn](args) if fn in ROWS else (None, None, None)
    except IndexError:
        return None
    return (suite, lines, filters) if suite and filters and "$" not in suite + "".join(filters) else None


def unrun(needs, runs, base):
    """The (suite, module path, test, lines) no run has: the configuration `base` lacks a line, and no row of the suite gives it with
    the ones it sets on `base` and names the test. `runs` is the row_runs of the gate's rows."""
    return [(s, path, t, n) for s, path, t, n in needs
            if base.lacks(n) and not any(rs == s and not base.lacks(n, lines) and any(f in "%s::%s" % (path, t) for f in filters)
                                         for rs, lines, filters in runs)]


def main(argv):
    needs, bare = sites()
    if "--bare" in argv:
        print("\n".join("%s:%d %s" % b[:3] for b in bare))
        return 0
    c = cell()
    for s, path, t, n in sorted({(s, path, t, "+".join(sorted(n))) for s, path, t, n in needs if c.lacks(n)}):
        print("%s %s::%s\t%s" % (s, path, t, n))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
