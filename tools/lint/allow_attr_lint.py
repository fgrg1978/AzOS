#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Lint attributes say why, and stop being true: `#[expect(lint, reason = "..")]`, not `#[allow(..)]`.

An `allow` stays after its reason is gone; an `expect` warns when the lint no longer fires, so the
attribute cannot outlive its cause. A site is a violation when it is

  noreason an `allow(..)` or `expect(..)` attribute with no `reason = ".."`,
           including one nested in `cfg_attr(..)`

Comments and strings are not looked at (tools/lib/codestrip.py). Every tracked .rs file counts,
third_party/ excluded. tools/lint/allow_attr.tsv lists the files that already have violations
(`path<TAB>count`, sorted): a file above its count or a new file with any fails, a file below its
count fails until --update lowers it, as in file_size_lint.py. Existing sites are not rewritten
here: the guardian of a component converts its own when it works there.

  allow_attr_lint.py              check the tree against the baseline (the gate row)
  allow_attr_lint.py --report     the files with violations, most first
  allow_attr_lint.py --update     rewrite the baseline from the tree
  allow_attr_lint.py --self-test  the tool's own canaries, on fixtures
"""
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import codestrip  # noqa: E402

ROOT = azos_tools.ROOT
BASELINE = "tools/lint/allow_attr.tsv"
CANDIDATE = re.compile(r"#!?\[[^\]]*?\b(?:allow|expect)\s*\(", re.S)
ATTRIBUTE = re.compile(r"#!?\[([^\]]*)\]", re.S)
SUPPRESSION = re.compile(r"\b(?:allow|expect)\s*\(([^)]*)\)", re.S)
REASON = re.compile(r',\s*reason\s*=\s*""\s*,?\s*$')
STRING = re.compile(r"""'"'|"(?:\\.|[^"\\])*\"""", re.S)


def violations(src):
    """Count attributes containing a lint suppression without a reason."""
    code = STRING.sub('""', codestrip.strip("x.rs", src))
    return sum(
        any(not REASON.search(args) for args in SUPPRESSION.findall(attr))
        for attr in ATTRIBUTE.findall(code)
    )


def tracked(root):
    out = subprocess.run(["git", "ls-files", "-z", "--", "*.rs"], cwd=root, capture_output=True, text=True, check=True).stdout
    return sorted(f for f in out.split("\0") if f.endswith(".rs") and not f.startswith("third_party/"))


def scan(root, files):
    counts = {}
    for f in files:
        p = os.path.join(root, f)
        if not os.path.isfile(p):
            continue
        with open(p, encoding="utf-8", errors="replace") as fh:
            src = fh.read()
        n = violations(src) if CANDIDATE.search(src) else 0
        if n:
            counts[f] = n
    return counts


def load_baseline(root):
    base = {}
    with open(os.path.join(root, BASELINE), encoding="utf-8") as fh:
        for line in fh:
            if line.strip() and not line.startswith("#"):
                path, n = line.rstrip("\n").split("\t")
                base[path] = int(n)
    return base


def write_baseline(root, counts):
    path = os.path.join(root, BASELINE)
    with open(path, encoding="utf-8") as fh:
        header = [l for l in fh if l.startswith("#")]
    with open(path, "w", encoding="utf-8") as fh:
        fh.writelines(header)
        for f, n in sorted(counts.items()):
            fh.write("%s\t%d\n" % (f, n))


def compare(counts, base):
    fails = []
    for f, n in sorted(counts.items()):
        if n > base.get(f, 0):
            fails.append("%s: %d lint attributes without reasons (baseline %d); write #[expect(lint, reason = \"..\")]"
                         % (f, n, base.get(f, 0)))
        elif n < base[f]:
            fails.append("%s: fell from %d to %d; allow_attr_lint.py --update lowers its ceiling" % (f, base[f], n))
    for f in sorted(set(base) - set(counts)):
        fails.append("%s: no violation left; allow_attr_lint.py --update drops it" % f)
    return fails


def self_test():
    bad = []

    def eq(name, got, want):
        if got != want:
            bad.append("%s: got %r, want %r" % (name, got, want))

    eq("allow", violations("#[allow(dead_code)]\nfn a() {}\n"), 1)
    eq("inner allow", violations("#![allow(clippy::all)]\n"), 1)
    eq("multi-line allow", violations("#[allow(\n    dead_code,\n)]\nfn a() {}\n"), 1)
    eq("cfg_attr allow", violations('#[cfg_attr(test, allow(dead_code))]\nfn a() {}\n'), 1)
    eq("allow with reason", violations('#[allow(dead_code, reason = "used by (other) targets")]'), 0)
    eq("expect with reason", violations('#[expect(dead_code, reason = "named only in asm")]\nfn a() {}\n'), 0)
    eq("expect without reason", violations("#[expect(dead_code)]\nfn a() {}\n"), 1)
    eq("conditional expect keeps its reason",
       violations('#[cfg_attr(test, expect(dead_code, reason = "test fixture"))]'), 0)
    eq("canary: removing a conditional expectation reason is counted",
       violations('#[cfg_attr(test, expect(dead_code))]'), 1)
    eq("a neighboring reason cannot cover a bare allow",
       violations('#[cfg_attr(test, expect(dead_code, reason = "fixture"), allow(unused_imports))]'), 1)
    eq("comment and string", violations('// #[allow(dead_code)]\nlet s = "#[allow(x)]";\n/* #[allow(y)] */\n'), 0)
    eq("a string over two lines hides nothing", violations('const A: &str = "a \\\n b";\n#[allow(x)]\nconst B: &str = "b";\n'), 1)
    eq("a quote character hides nothing", violations("const Q: char = '\"';\n#[allow(x)]\nconst B: &str = \"b\";\n"), 1)
    eq("a fn named allow", violations("fn allow(x: u8) {}\nlet r = allow(1);\n"), 0)
    eq("deny and warn", violations("#[deny(x)]\n#[warn(y)]\n"), 0)
    eq("two sites", violations("#[allow(a)]\nfn f() {}\n#[allow(b)]\nfn g() {}\n"), 2)
    eq("grew", len(compare({"a.rs": 2}, {"a.rs": 1})), 1)
    eq("new file", len(compare({"b.rs": 1}, {})), 1)
    eq("same", compare({"a.rs": 1}, {"a.rs": 1}), [])
    eq("fell and gone fail", [f.split(":")[0] for f in compare({"a.rs": 1}, {"a.rs": 2, "gone.rs": 1})], ["a.rs", "gone.rs"])
    with tempfile.TemporaryDirectory() as d:
        for name, text in (("bad.rs", "#[allow(dead_code)]\nfn a() {}\n"), ("ok.rs", '#[expect(dead_code, reason = "x")]\nfn a() {}\n'),
                           ("third_party/t.rs", "#[allow(x)]\n")):
            os.makedirs(os.path.dirname(os.path.join(d, name)) or d, exist_ok=True)
            with open(os.path.join(d, name), "w") as fh:
                fh.write(text)
        counts = scan(d, ["bad.rs", "ok.rs"])
        eq("canary: a planted allow is counted", counts, {"bad.rs": 1})
        eq("canary: it fails against an empty baseline", compare(counts, {}) != [], True)
        eq("canary: a compliant file passes", compare(scan(d, ["ok.rs"]), {}), [])
        os.makedirs(os.path.join(d, os.path.dirname(BASELINE)))
        with open(os.path.join(d, BASELINE), "w") as fh:
            fh.write("# SPDX\n")
        write_baseline(d, counts)
        eq("baseline round trip", load_baseline(d), counts)
    for b in bad:
        print("allow_attr self-test FAIL: " + b)
    if not bad:
        print("allow_attr self-test: ok")
    return 1 if bad else 0


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    counts = scan(ROOT, tracked(ROOT))
    if argv == ["--report"]:
        for f, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
            print("%5d  %s" % (n, f))
        print("allow_attr: %d violations in %d files" % (sum(counts.values()), len(counts)))
        return 0
    if argv == ["--update"]:
        write_baseline(ROOT, counts)
        print("allow_attr: baseline of %d violations in %d files" % (sum(counts.values()), len(counts)))
        return 0
    if argv:
        print(__doc__)
        return 2
    fails = compare(counts, load_baseline(ROOT))
    for f in fails:
        print("FAIL: " + f)
    if not fails:
        print("allow_attr ok: %d violations in %d files, none new" % (sum(counts.values()), len(counts)))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
