#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Every RUSTSEC ignore of deny.toml must still be needed and still guarded.

An ignore is stale when no tracked lockfile (outside third_party/) resolves the advisory's crate at an
affected version, or when its guard (tools/lint/deny_ignore_guards.tsv: id, file, needle) no longer holds:
the file is gone or no longer contains the needle. An ignore with no guard row fails too.

  deny_stale_ignore.py             check the tree
  deny_stale_ignore.py --self-test the version logic and both failure modes
"""
import os, re, subprocess, sys, tarfile

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../.."))
SNAP = "third_party/advisory-db/advisory-db.tar.xz"
GUARDS = "tools/lint/deny_ignore_guards.tsv"


def vtuple(v):
    nums = [int(x) for x in re.findall(r"\d+", re.split(r"[-+]", v)[0])[:3]]
    return tuple(nums + [0] * (3 - len(nums)))


def comparator(op, ver, v):
    t, w = vtuple(v), vtuple(ver)
    if op == ">=": return t >= w
    if op == ">": return t > w
    if op == "<=": return t <= w
    if op == "<": return t < w
    if op == "=": return t == w
    if op in ("^", "~"):
        parts = [int(x) for x in ver.split(".")]
        if op == "~" or parts[0] > 0: i = 0 if op == "^" else min(1, len(parts) - 1)
        else: i = next((k for k, p in enumerate(parts) if p), len(parts) - 1)
        hi = list(w[:i]) + [w[i] + 1] + [0] * (2 - i)
        return t >= w and t < tuple(hi)
    raise ValueError(op)


def matches(req, v):
    for part in req.split(","):
        m = re.fullmatch(r"\s*(>=|<=|>|<|=|\^|~)?\s*([0-9][0-9A-Za-z.+-]*)\s*", part)
        if not m: raise ValueError("version requirement %r" % req)
        if not comparator(m.group(1) or "^", m.group(2), v): return False
    return True


def affected(version, patched, unaffected):
    return not any(matches(r, version) for r in patched + unaffected)


def advisory(snap, rid):
    with tarfile.open(snap) as t:
        for m in t.getmembers():
            if m.name.endswith("/" + rid + ".md") and "/._" not in "/" + m.name:
                text = t.extractfile(m).read().decode("utf-8", "replace")
                lists = {k: re.findall(r'"([^"]+)"', (re.search(k + r"\s*=\s*\[(.*?)\]", text, re.S) or [0, ""])[1])
                         for k in ("patched", "unaffected")}
                return m.name.split("/")[-2], lists["patched"], lists["unaffected"]
    return None


def lock_packages(text):
    return re.findall(r'name = "([^"]+)"\nversion = "([^"]+)"\nsource = "registry', text)


def check(deny_text, snap, locks, guards, root):
    errors = []
    ids = re.findall(r'\bid\s*=\s*"(RUSTSEC-\d+-\d+)"', deny_text)
    for rid in ids:
        adv = advisory(snap, rid)
        if adv is None:
            errors.append("%s: not in the advisory snapshot" % rid)
            continue
        crate, patched, unaff = adv
        if not any(n == crate and affected(v, patched, unaff) for text in locks for n, v in lock_packages(text)):
            errors.append("%s: no lockfile resolves %s at an affected version: drop the ignore" % (rid, crate))
        rows = [g for g in guards if g[0] == rid]
        if not rows:
            errors.append("%s: no guard row in %s" % (rid, GUARDS))
        for _, path, needle in rows:
            try:
                held = needle in open(os.path.join(root, path), encoding="utf-8", errors="replace").read()
            except OSError:
                held = False
            if not held:
                errors.append("%s: guard gone: %s no longer contains %r" % (rid, path, needle))
    return errors


def read_guards(path):
    rows = []
    for line in open(path, encoding="utf-8"):
        if line.strip() and not line.startswith("#"):
            rows.append(tuple(line.rstrip("\n").split("\t")))
    return rows


def tree():
    files = subprocess.check_output(["git", "ls-files", "*Cargo.lock"], cwd=ROOT, text=True).split()
    return [open(os.path.join(ROOT, f), encoding="utf-8").read() for f in files if not f.startswith("third_party/")]


def self_test():
    assert matches(">=0.7.6", "0.7.6") and not matches(">=0.7.6", "0.5.5")
    assert matches("^5.1", "5.1.0") and not matches("^4.1", "5.1.0") and matches("^0.2.3", "0.2.9") and not matches("^0.2.3", "0.3.0")
    assert matches("<1.0, >=0.9", "0.9.5") and not matches("<1.0, >=0.9", "1.0.0")
    assert affected("0.9.10", [], []) and not affected("4.1.4", [">=4.1.4"], [])
    import tempfile
    d = tempfile.mkdtemp()
    snap = os.path.join(d, "db.tar.xz")
    adv = os.path.join(d, "RUSTSEC-2099-0001.md")
    open(adv, "w").write('```toml\n[advisory]\npackage = "foo"\n\n[versions]\npatched = [">=2.0.0"]\n```\n')
    with tarfile.open(snap, "w:xz") as t: t.add(adv, "crates/foo/RUSTSEC-2099-0001.md")
    open(os.path.join(d, "g.txt"), "w").write("keep this guard line\n")
    deny = 'ignore = [{ id = "RUSTSEC-2099-0001", reason = "x" }]'
    hit = ['name = "foo"\nversion = "1.9.0"\nsource = "registry+x"\n']
    fixed = ['name = "foo"\nversion = "2.0.0"\nsource = "registry+x"\n']
    ok = [("RUSTSEC-2099-0001", "g.txt", "keep this guard")]
    assert check(deny, snap, hit, ok, d) == []
    assert any("drop the ignore" in e for e in check(deny, snap, fixed, ok, d)), "stale ignore must be refused"
    assert any("guard gone" in e for e in check(deny, snap, hit, [("RUSTSEC-2099-0001", "g.txt", "removed text")], d))
    assert any("guard gone" in e for e in check(deny, snap, hit, [("RUSTSEC-2099-0001", "missing.txt", "x")], d))
    assert any("no guard row" in e for e in check(deny, snap, hit, [], d))
    print("deny_stale_ignore self-test: ok")


def main():
    if "--self-test" in sys.argv[1:]:
        return self_test()
    deny = open(os.path.join(ROOT, "deny.toml"), encoding="utf-8").read()
    errors = check(deny, os.path.join(ROOT, SNAP), tree(), read_guards(os.path.join(ROOT, GUARDS)), ROOT)
    for e in errors: print("FAIL " + e)
    if errors: sys.exit(1)
    print("deny ignores: %d, all needed and guarded" % len(re.findall(r'\bid\s*=\s*"RUSTSEC', deny)))


if __name__ == "__main__":
    main()
