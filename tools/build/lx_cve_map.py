#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""lx_cve_map.py -- which Linux CVEs touch the lx modules AzOS builds, offline.

    python3 tools/build/lx_cve_map.py --cves FILE [--linux DIR] [--kbuild DIR]
    python3 tools/build/lx_cve_map.py --self-test [--by-version]   (--by-version must fail)

The Linux CNA tracks each CVE by the git commit of its fix
(Documentation/process/cve.rst). FILE, written by the daily scan, holds one
CVE per line: `CVE-YYYY-N <fix commit> [<fix commit> ...]`, `#` comments; the
tool downloads nothing. For each fix commit it asks the Linux tree (DIR,
default third_party/linux; it needs the history the fixes are in) which files
the fix touches, and intersects them with the tree files every built module
was compiled from (<isa>/SOURCES of the Kbuild output, default
$AZOS_OUT/build/lx/kbuild, written by tools/build/lx_kbuild/kbuild-in.sh).

One line per CVE, `CVE<TAB>verdict<TAB>detail`:
  affected      a fix touches a file a module compiles and the pin has neither
                the fix nor a stable backport naming it; detail: <isa>/<module>,...
  fixed-in-pin  every fix that touches a module file is an ancestor of the pin,
                or a pin commit names it (stable's "commit <sha> upstream")
  not-affected  no fix touches a file any module compiles
  review        a fix commit the tree does not have: never read as not-affected

Exit 0 when every line is fixed-in-pin or not-affected, 3 when one is affected
or review, 1 on an error (unreadable input, no SOURCES, a malformed line).
"""

import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
import out_dir  # noqa: E402

REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
ISAS = ("riscv64", "aarch64", "x86_64")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
SHA_RE = re.compile(r"^[0-9a-f]{12,40}$")


class MapError(Exception):
    pass


def read_cves(text):
    """[(cve, [commit, ...])] from the scan's list."""
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        words = line.split("#", 1)[0].split()
        if not words:
            continue
        cve, fixes = words[0], [w.lower() for w in words[1:]]
        if not CVE_RE.match(cve) or not fixes or not all(SHA_RE.match(f) for f in fixes):
            raise MapError(f"line {n}: want `CVE-YYYY-N <fix sha, 12-40 hex> ...`, got {line!r}")
        out.append((cve, fixes))
    return out


def read_sources(kbuild):
    """tree path -> {<isa>/<module>} over every <isa>/SOURCES."""
    out, seen = {}, 0
    for isa in ISAS:
        p = os.path.join(kbuild, isa, "SOURCES")
        if not os.path.isfile(p):
            continue
        seen += 1
        with open(p, encoding="utf-8") as f:
            for n, line in enumerate(f, 1):
                parts = line.split()
                if len(parts) != 2:
                    raise MapError(f"{p}:{n}: want `<module> <path>`, got {line!r}")
                out.setdefault(parts[1], set()).add(f"{isa}/{parts[0]}")
    if not seen:
        raise MapError(f"no <isa>/SOURCES under {kbuild} (make lx-kbuild)")
    return out


def git(tree, *args):
    r = subprocess.run(["git", "-C", tree, "-c", "core.hooksPath=/dev/null", *args],
                       capture_output=True, text=True)
    return r.returncode, r.stdout


class Tree:
    def __init__(self, path):
        self.path = path
        rc, head = git(path, "rev-parse", "--verify", "HEAD^{commit}")
        if rc:
            raise MapError(f"{path}: not a git tree with a HEAD")
        self.head = head.strip()

    def files(self, sha):
        """The files the commit touches, or None when the tree lacks it."""
        rc, _ = git(self.path, "cat-file", "-e", f"{sha}^{{commit}}")
        if rc:
            return None
        rc, out = git(self.path, "diff-tree", "--no-commit-id", "--name-only", "-r", "-m", "--root", sha)
        if rc:
            raise MapError(f"git diff-tree {sha} failed")
        return {l for l in out.splitlines() if l}

    def in_pin(self, sha):
        rc, _ = git(self.path, "merge-base", "--is-ancestor", sha, self.head)
        if rc == 0:
            return True
        rc, out = git(self.path, "log", "-1", "--format=%H", "-F", f"--grep={sha}", self.head)
        return rc == 0 and bool(out.strip())


def verdict(fixes, tree, sources, by_version=False):
    """(verdict, detail) for one CVE. `by_version` is the canary: a matcher that
    ignores which files the fix touches, as a version-only scanner does."""
    hit, open_fix = set(), False
    every = set().union(*sources.values()) if sources else set()
    for sha in fixes:
        files = tree.files(sha)
        if files is None:
            return "review", f"fix {sha} is not in {tree.path}"
        mods = every if by_version else set().union(set(), *(sources.get(f, set()) for f in files))
        if mods:
            hit |= mods
            open_fix |= not tree.in_pin(sha)
    if not hit:
        return "not-affected", "-"
    return ("affected" if open_fix else "fixed-in-pin"), ",".join(sorted(hit))


def run(cves, tree, sources, by_version=False):
    return [(cve, *verdict(fixes, tree, sources, by_version)) for cve, fixes in cves]


def self_test(by_version=False):
    with tempfile.TemporaryDirectory() as d:
        repo = os.path.join(d, "linux")
        env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "HOME": d, "GIT_AUTHOR_NAME": "t",
               "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t",
               "GIT_AUTHOR_DATE": "2000-01-01T00:00:00Z", "GIT_COMMITTER_DATE": "2000-01-01T00:00:00Z"}

        def g(*args):
            r = subprocess.run(["git", "-C", repo, "-c", "core.hooksPath=/dev/null", *args],
                               capture_output=True, text=True, env=env)
            if r.returncode:
                raise MapError(f"git {args}: {r.stderr}")
            return r.stdout.strip()

        def commit(path, text, msg):
            p = os.path.join(repo, path)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "a") as f:
                f.write(text)
            g("add", path)
            g("commit", "-q", "-m", msg)
            return g("rev-parse", "HEAD")

        os.makedirs(repo)
        g("init", "-q", "-b", "pin")
        commit("drivers/media/i2c/imx219.c", "a\n", "base")
        commit("drivers/net/other.c", "a\n", "base 2")
        commit("include/linux/xz.h", "a\n", "base 3")
        fixed = commit("drivers/media/i2c/imx219.c", "b\n", "imx219: fix")
        elsewhere = commit("drivers/net/other.c", "b\n", "other: fix")
        g("checkout", "-q", "-b", "mainline")
        open_fix = commit("drivers/media/i2c/imx219.c", "c\n", "imx219: fix 2")
        backported = commit("include/linux/xz.h", "c\n", "xz: fix")
        g("checkout", "-q", "pin")
        commit("include/linux/xz.h", "d\n", f"xz: fix\n\ncommit {backported} upstream.\n")
        sources = {"drivers/media/i2c/imx219.c": {"riscv64/imx219.ko", "aarch64/imx219.ko"},
                   "include/linux/xz.h": {"riscv64/xz_dec.ko"}}
        kb = os.path.join(d, "kbuild")
        os.makedirs(os.path.join(kb, "riscv64"))
        with open(os.path.join(kb, "riscv64", "SOURCES"), "w") as f:
            f.write("imx219.ko drivers/media/i2c/imx219.c\nxz_dec.ko include/linux/xz.h\n")
        assert read_sources(kb) == {"drivers/media/i2c/imx219.c": {"riscv64/imx219.ko"},
                                    "include/linux/xz.h": {"riscv64/xz_dec.ko"}}
        cves = read_cves(f"# scan\nCVE-2025-0001 {fixed}\nCVE-2025-0002 {elsewhere}\n"
                         f"CVE-2025-0003 {open_fix}\nCVE-2025-0004 {backported}\n"
                         f"CVE-2025-0005 {'d' * 40}\nCVE-2025-0006 {elsewhere} {open_fix[:12]}\n")
        got = {c: (v, det) for c, v, det in run(cves, Tree(repo), sources, by_version)}
        want = {"CVE-2025-0001": ("fixed-in-pin", "aarch64/imx219.ko,riscv64/imx219.ko"),
                "CVE-2025-0002": ("not-affected", "-"),
                "CVE-2025-0003": ("affected", "aarch64/imx219.ko,riscv64/imx219.ko"),
                "CVE-2025-0004": ("fixed-in-pin", "riscv64/xz_dec.ko"),
                "CVE-2025-0006": ("affected", "aarch64/imx219.ko,riscv64/imx219.ko")}
        for cve, w in want.items():
            assert got[cve] == w, f"{cve}: {got[cve]}, want {w}"
        assert got["CVE-2025-0005"][0] == "review", got["CVE-2025-0005"]
        for bad in ("CVE-2025-1 abcdefabcdef", "CVE-2025-0001", "CVE-2025-0001 --output=x",
                    "CVE-2025-0001 abcdef"):
            try:
                read_cves(bad)
            except MapError:
                continue
            raise AssertionError(f"a malformed line was read: {bad!r}")
    print("lx_cve_map: self-test ok (affected, fixed in the pin or by a backport, not affected, review)")


def main(argv):
    try:
        if "--self-test" in argv:
            self_test(by_version="--by-version" in argv)
            return 0
        args = dict(zip(argv[1::2], argv[2::2]))
        if "--cves" not in args or len(argv) % 2 == 0 or set(args) - {"--cves", "--linux", "--kbuild"}:
            print(__doc__.split("\n\n")[1], file=sys.stderr)
            return 2
        with open(args["--cves"], encoding="utf-8") as f:
            cves = read_cves(f.read())
        tree = Tree(args.get("--linux", os.path.join(REPO, "third_party", "linux")))
        sources = read_sources(args.get("--kbuild", os.path.join(out_dir.out_root(), "build", "lx", "kbuild")))
        rows = run(cves, tree, sources)
    except (MapError, AssertionError, OSError) as e:
        print(f"lx_cve_map: {e}", file=sys.stderr)
        return 1
    for row in rows:
        print("\t".join(row))
    return 3 if any(v in ("affected", "review") for _, v, _ in rows) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
