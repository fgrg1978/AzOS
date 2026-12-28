#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Every advisory ignore of deny.toml must still be needed and still guarded.

A RUSTSEC ignore is stale when no tracked lockfile (outside third_party/) resolves the advisory's crate at an
affected version. A CVE ignore is stale when no row of third_party/known_cves.tsv with its id names a pinned
component (third_party/MANIFEST.json, VENDOR_PIN) at an affected version. An id of any other form cannot be
told stale and fails. Every ignore also needs its guard (tools/lint/deny_ignore_guards.tsv: id, file, needle)
to hold: the file is there and still contains the needle. An ignore with no guard row fails too.

  deny_stale_ignore.py             check the tree
  deny_stale_ignore.py --self-test the version logic and every failure mode
"""
import json, os, re, subprocess, sys, tarfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import third_party_versions as pins  # noqa: E402

ROOT = azos_tools.ROOT
SNAP = "third_party/advisory-db/advisory-db.tar.xz"
GUARDS = "tools/lint/deny_ignore_guards.tsv"
CVES = "third_party/known_cves.tsv"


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


def rustsec_need(rid, snap, locks):
    adv = advisory(snap, rid)
    if adv is None:
        return "%s: not in the advisory snapshot" % rid
    crate, patched, unaff = adv
    if not any(n == crate and affected(v, patched, unaff) for text in locks for n, v in lock_packages(text)):
        return "%s: no lockfile resolves %s at an affected version: drop the ignore" % (rid, crate)
    return None


def cve_need(rid, cves, comps):
    rows = [r for r in cves if r[1] == rid]
    if not rows:
        return "%s: no row in %s" % (rid, CVES)
    if not any(c == comp and pins.affected(ver, fixed) for c, _, fixed, _ in rows for comp, ver in comps):
        return "%s: no pinned component is affected any more: drop the ignore" % rid
    return None


def check(deny_text, snap, locks, guards, root, cves=(), comps=()):
    errors = []
    ids = re.findall(r'\bid\s*=\s*"([^"]+)"', deny_text)
    for rid in ids:
        if re.fullmatch(r"RUSTSEC-\d+-\d+", rid):
            stale = rustsec_need(rid, snap, locks)
        elif re.fullmatch(r"CVE-\d+-\d+", rid):
            stale = cve_need(rid, cves, comps)
        else:
            stale = "%s: neither a RUSTSEC nor a CVE id: nothing can tell it stale" % rid
        if stale:
            errors.append(stale)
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
    cve = 'ignore = [{ id = "CVE-2099-0002", reason = "x" }]'
    cves = [("boot", "CVE-2099-0002", "2027.01", "s")]
    guard = [("CVE-2099-0002", "g.txt", "keep this guard")]
    assert check(cve, snap, [], guard, d, cves, [("boot", "2026.10")]) == []
    assert any("drop the ignore" in e for e in check(cve, snap, [], guard, d, cves, [("boot", "2027.01")])), \
        "a CVE ignore past its fix must be refused"
    assert any("no row in" in e for e in check(cve, snap, [], guard, d, [], [("boot", "2026.10")]))
    assert any("no guard row" in e for e in check(cve, snap, [], [], d, cves, [("boot", "2026.10")]))
    assert any("guard gone" in e for e in check(cve, snap, [], [("CVE-2099-0002", "g.txt", "x y")], d, cves,
                                                [("boot", "2026.10")]))
    assert any("nothing can tell it stale" in e for e in check('{ id = "GHSA-aaaa-bbbb-cccc" }', snap, [], [], d))
    print("deny_stale_ignore self-test: ok")


def pinned_components():
    manifest = json.load(open(os.path.join(ROOT, "third_party", "MANIFEST.json"), encoding="utf-8"))
    vendor, _ = pins.parse_vendor_pin(os.path.join(ROOT, "third_party", "VENDOR_PIN"))
    patched, _ = pins.parse_patches(ROOT)
    return pins.components(manifest, vendor, patched)


def main():
    if "--self-test" in sys.argv[1:]:
        return self_test()
    deny = open(os.path.join(ROOT, "deny.toml"), encoding="utf-8").read()
    cves, cve_errs = pins.parse_cves(os.path.join(ROOT, CVES))
    errors = cve_errs + check(deny, os.path.join(ROOT, SNAP), tree(), read_guards(os.path.join(ROOT, GUARDS)), ROOT,
                              cves, pinned_components())
    for e in errors: print("FAIL " + e)
    if errors: sys.exit(1)
    print("deny ignores: %d, all needed and guarded" % len(re.findall(r'\bid\s*=\s*"', deny)))


if __name__ == "__main__":
    main()
