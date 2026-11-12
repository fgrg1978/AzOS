#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Proof that a refactor commit range only moved code (the split-proof kit).

A split front runs it before and after the cut. It collects, at each of the two checkouts:

  P1 text     the multiset of normalized lines of the files involved (the parent and the
              new files). Normalized: whitespace trimmed, blank lines dropped, and the
              edits a cut needs removed (`mod x;`/`#[path]`/`pub use` lines, `use super::*;`,
              `pub(super)`/`pub(crate)` tokens (dropped), `super::super::` read as `super::`). What is
              left must be equal before and after: a cut-and-paste with no stray edit.
  P2 tests    `cargo test -- --list` test names per host suite the files reach
              (rows_for_diff.host_suites): the same NAMES, not just the same count.
  P3 symbols  `llvm-nm -S -C --defined-only` per kernel ELF (label=path), the moved module
              segment (`::seg::`) removed from each symbol path: the same symbols, and the
              total size within tools/lint/size_budget.py's tolerance.
  P4 rows     the gate rows `rows_for_diff.py --files` selects: the rows of the old path
              equal the union of the rows of every new path.

  split_proof.py collect --out F.json --files A.rs B.rs ... [--root DIR] [--module seg[,seg...]]
                         [--elf label=path ...] [--suites a,b | --no-suites] [--text-only]
  split_proof.py compare BEFORE.json AFTER.json
  split_proof.py range BASE HEAD --files A.rs B.rs ... [same options]   (two scratch worktrees)
  split_proof.py --self-test

`--text-only` is P1 and P4 only: no cargo, no ELF. Builds are the caller's: pass the ELFs each
checkout built (`--elf riscv64-qemu=out/.../kernel`). `range` collects P3 only for the ELFs it is
given by label, as `--elf label=path-relative-to-the-checkout`.
"""
import collections
import json
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = azos_tools.ROOT

CUT_LINE = re.compile(r"^\s*(?:#\[path\s*=.*\]|(?:pub(?:\([a-z]+\))?\s+)?mod\s+\w+\s*;|pub(?:\([a-z]+\))?\s+use\s+[^;]*;|use\s+super::\*;)\s*$")
SPDX_LINE = re.compile(r"^\s*(?://|#)\s*SPDX-(?:License-Identifier|FileCopyrightText):")
VIS_TOKEN = re.compile(r"\bpub\((?:super|crate)\)\s+")


def norm_line(line):
    """The line with a cut's edits removed, or None when the line is one of them."""
    if CUT_LINE.match(line) or SPDX_LINE.match(line):
        return None
    line = VIS_TOKEN.sub("", line)
    line = line.replace("super::super::", "super::")
    line = " ".join(line.split())
    return line or None


def text_multiset(texts):
    c = collections.Counter()
    for t in texts:
        for line in t.splitlines():
            n = norm_line(line)
            if n is not None:
                c[n] += 1
    return c


def sh(cmd, cwd, env=None):
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, env=env)
    return r.returncode, r.stdout, r.stderr


def read(root, rel):
    try:
        with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def rows_of(root, path):
    rc, out, _ = sh([sys.executable, "tools/gate/rows_for_diff.py", "--files", path], root)
    return sorted(set(l for l in out.splitlines() if l.strip()))


def host_suites(root, files):
    rc, out, err = sh([sys.executable, "tools/gate/rows_for_diff.py", "--host", "--files"] + list(files), root)
    if rc:
        raise RuntimeError("rows_for_diff --host: " + err.strip()[:200])
    return sorted(set(l.strip() for l in out.splitlines() if l.strip()))


def test_names(root, suite):
    env = dict(os.environ)
    env.setdefault("CARGO_NET_OFFLINE", "true")
    rc, out, err = sh(["cargo", "test", "--", "--list"], os.path.join(root, suite), env)
    if rc:
        raise RuntimeError("cargo test --list in %s: %s" % (suite, err.strip()[-300:]))
    return sorted(l[:-len(": test")] for l in out.splitlines() if l.endswith(": test"))


def llvm_nm():
    d = os.environ.get("LLVM_BIN")
    if d:
        return os.path.join(d, "llvm-nm")
    rc, out, _ = sh(["rustc", "--print", "sysroot"], ROOT)
    if rc == 0:
        for dp, _, names in os.walk(os.path.join(out.strip(), "lib/rustlib")):
            if "llvm-nm" in names:
                return os.path.join(dp, "llvm-nm")
    return "llvm-nm"


def symbols(elf, module):
    rc, out, err = sh([llvm_nm(), "-S", "-C", "--defined-only", elf], ROOT)
    if rc:
        raise RuntimeError("llvm-nm %s: %s" % (elf, err.strip()[:200]))
    syms = {}
    for line in out.splitlines():
        f = line.split(None, 3)
        if len(f) < 4 or not re.fullmatch(r"[0-9a-fA-F]+", f[1]):
            continue
        name = f[3]
        if name.startswith(".L"):
            continue
        for seg in (module or "").split(","):
            if seg:
                name = name.replace("::%s::" % seg, "::")
        syms[name] = syms.get(name, 0) + int(f[1], 16)
    return syms


def collect(root, files, module=None, elfs=(), suites=None, text_only=False):
    data = {"files": list(files), "module": module,
            "text": {k: v for k, v in sorted(text_multiset(read(root, f) for f in files).items())},
            "rows": {f: rows_of(root, f) for f in files if os.path.exists(os.path.join(root, f))}}
    if not text_only:
        names = host_suites(root, files) if suites is None else suites
        data["tests"] = {s: test_names(root, s) for s in names}
        data["symbols"] = {}
        for item in elfs:
            label, path = item.split("=", 1)
            data["symbols"][label] = symbols(path if os.path.isabs(path) else os.path.join(root, path), module)
    return data


def tolerance(total):
    import size_budget
    return size_budget.tolerance(total)


def compare(before, after):
    """The list of what differs; empty when the cut moved code and nothing else."""
    bad = []
    bt, at = before["text"], after["text"]
    for line in sorted(set(bt) | set(at)):
        if bt.get(line, 0) != at.get(line, 0):
            bad.append("P1 text: %d before, %d after: %s" % (bt.get(line, 0), at.get(line, 0), line[:100]))
    if "tests" in before and "tests" in after:
        for s in sorted(set(before["tests"]) | set(after["tests"])):
            b, a = before["tests"].get(s), after["tests"].get(s)
            if b is None or a is None:
                bad.append("P2 tests: suite %s is reached %s" % (s, "only after" if b is None else "only before"))
                continue
            for n in sorted(set(b) - set(a)):
                bad.append("P2 tests: %s lost %s" % (s, n))
            for n in sorted(set(a) - set(b)):
                bad.append("P2 tests: %s gained %s" % (s, n))
    elif ("tests" in before) != ("tests" in after):
        bad.append("P2 tests: collected on one side only")
    for label in sorted(set(before.get("symbols", {})) | set(after.get("symbols", {}))):
        b, a = before.get("symbols", {}).get(label), after.get("symbols", {}).get(label)
        if b is None or a is None:
            bad.append("P3 symbols: %s on one side only" % label)
            continue
        for n in sorted(set(b) - set(a))[:20]:
            bad.append("P3 symbols: %s lost %s" % (label, n[:100]))
        for n in sorted(set(a) - set(b))[:20]:
            bad.append("P3 symbols: %s gained %s" % (label, n[:100]))
        tb, ta = sum(b.values()), sum(a.values())
        if abs(ta - tb) > tolerance(tb):
            bad.append("P3 symbols: %s total %d -> %d B (%+d, tolerance %d)" % (label, tb, ta, ta - tb, tolerance(tb)))
    rb = set(r for rs in before["rows"].values() for r in rs)
    ra = set(r for rs in after["rows"].values() for r in rs)
    for r in sorted(rb - ra):
        bad.append("P4 rows: no longer selected: %s" % r)
    for r in sorted(ra - rb):
        bad.append("P4 rows: newly selected: %s" % r)
    return bad


def self_test():
    bad = []

    def expect(what, ok):
        if not ok:
            bad.append(what)

    parent = "use a::b;\nfn f() {\n    one();\n}\n\n#[test]\nfn t_one() {}\nfn g() { two(); }\n"
    child1 = "use super::*;\npub(super) fn f() {\n    one();\n}\n#[test]\nfn t_one() {}\n"
    child2 = "fn g() { two(); }\nuse a::b;\n"
    shell = "#[path = \"x/f.rs\"]\nmod f;\npub use f::*;\n"
    before = {"files": ["p.rs"], "module": "f", "text": dict(text_multiset([parent])),
              "rows": {"p.rs": ["row a", "row b"]},
              "tests": {"tests/host/s": ["t_one"]}, "symbols": {"rv": {"k::f": 100, "k::g": 50}}}

    def after(**kw):
        d = {"files": ["p.rs", "x/f.rs"], "module": "f", "text": dict(text_multiset([shell, child1, child2])),
             "rows": {"p.rs": ["row a"], "x/f.rs": ["row b"]},
             "tests": {"tests/host/s": ["t_one"]}, "symbols": {"rv": {"k::f": 100, "k::g": 50}}}
        d.update(kw)
        return d

    expect("a clean cut passes: %s" % compare(before, after()), compare(before, after()) == [])
    expect("a lost test fails (canary)",
           any("lost t_one" in m for m in compare(before, after(tests={"tests/host/s": []}))))
    expect("a renamed test fails", any("gained t_two" in m for m in compare(before, after(tests={"tests/host/s": ["t_two"]}))))
    expect("a suite that is no longer reached fails",
           any("only before" in m for m in compare(before, after(tests={}))))
    stray = dict(text_multiset([shell, child1.replace("one()", "one(1)"), child2]))
    expect("a stray edit in moved text fails", any(m.startswith("P1") for m in compare(before, after(text=stray))))
    dropped = dict(text_multiset([shell, child1]))
    expect("a dropped function fails", any(m.startswith("P1") for m in compare(before, after(text=dropped))))
    expect("a symbol lost fails", any("lost k::g" in m for m in compare(before, after(symbols={"rv": {"k::f": 100}}))))
    expect("a symbol grown past the tolerance fails",
           any("tolerance" in m for m in compare(before, after(symbols={"rv": {"k::f": 100000, "k::g": 50}}))))
    expect("growth inside the tolerance passes", compare(before, after(symbols={"rv": {"k::f": 160, "k::g": 50}})) == [])
    expect("a row no longer selected fails", any(m.startswith("P4") for m in compare(before, after(rows={"p.rs": ["row a"]}))))
    expect("an extra row fails", any("newly selected" in m for m in compare(before, after(rows={"p.rs": ["row a", "row b", "row c"]}))))
    expect("norm: cut edits only",
           norm_line("    pub(super) fn x() {") == "fn x() {" and norm_line("mod x;") is None
           and norm_line("    use super::*;") is None and norm_line("pub use x::y;") is None
           and norm_line("use super::super::z;") == "use super::z;" and norm_line("   ") is None)
    for b in bad:
        print("FAIL " + b)
    if not bad:
        print("split_proof: self-test ok")
    return 1 if bad else 0


def worktree_dir():
    rc, out, _ = sh(["git", "rev-parse", "--path-format=absolute", "--git-common-dir"], ROOT)
    return os.path.join(os.path.dirname(os.path.dirname(out.strip())), "wt")


def opts(argv):
    o = {"files": [], "elf": [], "module": None, "suites": None, "text_only": False, "out": None, "root": ROOT}
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--files":
            i += 1
            while i < len(argv) and not argv[i].startswith("--"):
                o["files"].append(argv[i])
                i += 1
            continue
        if a == "--text-only":
            o["text_only"] = True
        elif a == "--no-suites":
            o["suites"] = []
        elif a in ("--out", "--root", "--module", "--suites", "--elf"):
            i += 1
            v = argv[i]
            if a == "--elf":
                o["elf"].append(v)
            elif a == "--suites":
                o["suites"] = [s for s in v.split(",") if s]
            else:
                o[a[2:]] = v
        else:
            raise SystemExit("split_proof: unknown option " + a)
        i += 1
    return o


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    if argv[:1] == ["collect"]:
        o = opts(argv[1:])
        data = collect(o["root"], o["files"], o["module"], o["elf"], o["suites"], o["text_only"])
        with open(o["out"], "w") as fh:
            json.dump(data, fh, indent=1, sort_keys=True)
        print("split_proof: collected %d files, %d distinct lines" % (len(o["files"]), len(data["text"])))
        return 0
    if argv[:1] == ["compare"] and len(argv) == 3:
        with open(argv[1]) as fb, open(argv[2]) as fa:
            bad = compare(json.load(fb), json.load(fa))
        print("\n".join(bad) if bad else "split_proof: ok (moved text preserved, tests, symbols and rows unchanged)")
        return 1 if bad else 0
    if argv[:1] == ["range"] and len(argv) >= 3:
        base, head, o = argv[1], argv[2], opts(argv[3:])
        got = []
        with tempfile.TemporaryDirectory(prefix="split-proof-", dir=worktree_dir()) as tmp:
            for name, ref in (("before", base), ("after", head)):
                wt = os.path.join(tmp, name)
                rc, _, err = sh(["git", "worktree", "add", "--detach", wt, ref], ROOT)
                if rc:
                    raise SystemExit("split_proof: " + err.strip())
                try:
                    got.append(collect(wt, o["files"], o["module"], o["elf"], o["suites"], o["text_only"]))
                finally:
                    sh(["git", "worktree", "remove", "--force", wt], ROOT)
        bad = compare(got[0], got[1])
        print("\n".join(bad) if bad else "split_proof: ok (moved text preserved, tests, symbols and rows unchanged)")
        return 1 if bad else 0
    sys.stderr.write(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
