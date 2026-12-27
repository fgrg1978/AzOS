#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Version manifest of the third-party code in the tree.

third_party/MANIFEST.json names each source tree (limine, linux, lvgl,
u-boot): upstream, tag, version, pinned commit and the date the pin was taken.
Its `packages` name each package copied into third_party/<name> from a release archive:
version, licence, the archive's sha256 and the sha256 of every file kept.
third_party/VENDOR_PIN names each vendored registry crate. This script

  * checks the manifest against .gitmodules (same trees, same upstream and tag),
    the index (the gitlink is the commit), the tag (the version is its number) and,
    when a tree is checked out, its HEAD;
  * checks that third_party/<package> holds exactly the files listed, byte for byte;
  * checks VENDOR_PIN is well formed;
  * prints every pin;
  * refuses a pin with no `check` row in third_party/known_cves.tsv for its exact version,
    or whose check is older than MAX_CHECK_AGE_DAYS, so "none known" differs from "never looked";
  * reports each pin a CVE row of third_party/known_cves.tsv says is affected (a list kept by
    hand; nothing here reads the network). A reported CVE fails the check unless deny.toml
    already accepts that advisory id in its [advisories] ignore list.

Usage: python3 tools/lint/third_party_versions.py [--quiet] [--cves FILE] | --self-test
"""
import hashlib
import datetime
import json
import os
import re
import subprocess
import sys

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../.."))
SHA = re.compile(r"^[0-9a-f]{64}$")
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
COMMIT = re.compile(r"^[0-9a-f]{40}$")
MAX_CHECK_AGE_DAYS = 90


def git(root, *args):
    r = subprocess.run(["git", "-C", root, *args], capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 else None


def submodules(root):
    out = git(root, "config", "-f", ".gitmodules", "--get-regexp", r"^submodule\.") or ""
    mods = {}
    for line in out.splitlines():
        k, _, v = line.partition(" ")
        name, _, key = k[len("submodule."):].rpartition(".")
        mods.setdefault(name, {})[key] = v
    return mods


def gitlinks(root):
    out = git(root, "ls-files", "-s") or ""
    return {f[3]: f[1] for f in (ln.split(None, 3) for ln in out.splitlines()) if len(f) == 4 and f[0] == "160000"}


def vkey(v):
    """Numeric tuple of a version ('1_36_1', 'v7.3.10', '2026.10', '10.8.5-binary')."""
    m = re.match(r"^v?(\d+(?:[._]\d+)*)", v)
    return tuple(int(x) for x in re.split(r"[._]", m.group(1))) if m else None


def fixed_keys(fixed):
    keys = [vkey(x) for x in fixed.split(",")]
    return None if not keys or None in keys else keys


def series(k):
    """Semver-compatible line of a version: 1.x.y, 0.9.y or 0.0.3."""
    k = tuple(k) + (0,) * (3 - len(k))
    return k[:1] if k[0] else k[:2] if k[1] else k[:3]


def affected(ver, fixed):
    """`fixed` lists the first fixed version of each line: a pin below the highest one is
    affected unless a fixed version of its own line is at or below it."""
    v, keys = vkey(ver), fixed_keys(fixed)
    if v < max(keys):
        return not any(k <= v and series(k) == series(v) for k in keys)
    return False


def comp_version(t):
    return t["version"] or t["commit"][:12]


def parse_vendor_pin(path):
    pins, errs = [], []
    for n, line in enumerate(open(path), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        f = line.split()
        if len(f) not in (3, 4) or not SHA.match(f[2]) or (len(f) == 4 and f[3] != "pruned") or vkey(f[1]) is None:
            errs.append(f"VENDOR_PIN:{n}: not `name version sha256 [pruned]`: {line[:60]}")
            continue
        pins.append((f[0], f[1]))
    dup = {p for p in pins if pins.count(p) > 1}
    errs += [f"VENDOR_PIN: {n} {v} listed twice" for n, v in sorted(dup)]
    return pins, errs


def parse_patches(root):
    """(name, version) of each crate carried with our changes in third_party/patches: a path
    dependency, so no lockfile scan sees it, and its advisories are only checked here."""
    base = os.path.join(root, "third_party", "patches")
    pins, errs = [], []
    for d in sorted(os.listdir(base)) if os.path.isdir(base) else []:
        if not os.path.isdir(os.path.join(base, d)):
            continue
        path = os.path.join(base, d, "Cargo.toml")
        section, got = None, {}
        for line in open(path) if os.path.exists(path) else []:
            line = line.strip()
            if line.startswith("["):
                section = line
            elif section == "[package]":
                m = re.match(r'^(name|version)\s*=\s*"([^"]+)"\s*$', line)
                if m:
                    got.setdefault(m.group(1), m.group(2))
        if "name" not in got or vkey(got.get("version", "")) is None:
            errs.append(f"patches/{d}: no literal [package] name and version in Cargo.toml")
            continue
        pins.append((got["name"], got["version"]))
    return pins, errs


def _lines(path):
    if not os.path.exists(path):
        return
    for n, line in enumerate(open(path), 1):
        if line.strip() and not line.startswith("#"):
            yield n, line.rstrip("\n").split("\t")


def parse_cves(path):
    rows, errs = [], []
    for n, f in _lines(path):
        if f[0] == "check":
            continue
        if len(f) != 4 or not f[1] or fixed_keys(f[2]) is None:
            errs.append(f"{os.path.basename(path)}:{n}: need component<TAB>id<TAB>fixed_in[,fixed_in]<TAB>summary")
            continue
        rows.append(tuple(f))
    return rows, errs


def parse_checks(path):
    checks, errs = {}, []
    for n, f in _lines(path):
        if f[0] != "check":
            continue
        if len(f) != 5 or not f[1] or not f[2] or not DATE.match(f[3]) or not f[4].strip():
            errs.append(f"{os.path.basename(path)}:{n}: need check<TAB>component<TAB>version<TAB>YYYY-MM-DD<TAB>source")
            continue
        if (f[1], f[2]) in checks:
            errs.append(f"{os.path.basename(path)}:{n}: {f[1]} {f[2]} checked twice")
        checks[(f[1], f[2])] = (f[3], f[4])
    return checks, errs


def deny_ignores(root):
    path = os.path.join(root, "deny.toml")
    if not os.path.exists(path):
        return set()
    m = re.search(r"^ignore\s*=\s*\[(.*?)^\]", open(path).read(), re.S | re.M)
    return set(re.findall(r'id\s*=\s*"([A-Z]+-\d{4}-\d+)"', m.group(1))) if m else set()


def check_manifest(root, manifest, *, check_checkout=True):
    errs = []
    mods, links = submodules(root), gitlinks(root)
    trees = manifest.get("trees", [])
    names = [t.get("name") for t in trees]
    if len(set(names)) != len(names):
        errs.append("MANIFEST: a tree is listed twice")
    want = {n.split("/", 1)[1] for n in mods}
    if set(names) != want:
        errs.append(f"MANIFEST trees {sorted(names)} != .gitmodules {sorted(want)}")
    for t in trees:
        n, path = t.get("name"), f"third_party/{t.get('name')}"
        m = mods.get(path)
        if m is None:
            continue
        if t.get("upstream") != m.get("url"):
            errs.append(f"{n}: upstream {t.get('upstream')} != .gitmodules {m.get('url')}")
        if t.get("tag") != m.get("tag"):
            errs.append(f"{n}: tag {t.get('tag')} != .gitmodules {m.get('tag')}")
        if not COMMIT.match(t.get("commit") or "") or t.get("commit") != links.get(path):
            errs.append(f"{n}: commit {t.get('commit')} != gitlink {links.get(path)}")
        if not DATE.match(t.get("pinned") or ""):
            errs.append(f"{n}: pinned {t.get('pinned')!r} is not YYYY-MM-DD")
        v, tag = t.get("version"), t.get("tag")
        if tag:
            if v is None or vkey(v) != vkey(tag):
                errs.append(f"{n}: version {v} is not the number of tag {tag}")
        elif v is not None:
            errs.append(f"{n}: version {v} with no tag (a commit pin has version null)")
        sub = os.path.join(root, path)
        if check_checkout and os.path.exists(os.path.join(sub, ".git")):
            head = git(sub, "rev-parse", "HEAD")
            if head != t.get("commit"):
                errs.append(f"{n}: checkout HEAD {head} != manifest {t.get('commit')}")
    return errs


def check_packages(root, manifest):
    errs = []
    for p in manifest.get("packages", []):
        n, files = p.get("name"), p.get("files") or {}
        for key, form in (("version", re.compile(r"^\d+(\.\d+)+$")), ("archive_sha256", SHA), ("pinned", DATE)):
            if not form.match(p.get(key) or ""):
                errs.append(f"{n}: {key} {p.get(key)!r} is malformed")
        base = os.path.join(root, "third_party", n)
        have = {os.path.relpath(os.path.join(d, f), base) for d, subs, fs in os.walk(base)
                if not d.endswith("__pycache__") for f in fs}
        errs += [f"{n}: {f} is not in the manifest" for f in sorted(have - set(files))]
        if not files:
            errs.append(f"{n}: no file is pinned")
        for f, sha in sorted(files.items()):
            if f not in have:
                errs.append(f"{n}: {f} is missing")
                continue
            with open(os.path.join(base, f), "rb") as fh:
                got = hashlib.sha256(fh.read()).hexdigest()
            if got != sha:
                errs.append(f"{n}: {f} has sha256 {got}, the manifest {sha}")
    return errs


def components(manifest, vendor, patched=()):
    comps = ([(t["name"], comp_version(t)) for t in manifest.get("trees", [])]
             + [(p["name"], p["version"]) for p in manifest.get("packages", [])]
             + [(f"crate:{n}", v) for n, v in list(vendor) + list(patched)])
    return list(dict.fromkeys(comps))


def check_ages(comps, checks, today):
    errs = []
    for comp, ver in comps:
        c = checks.get((comp, ver))
        if c is None:
            errs.append(f"{comp} {ver}: no CVE check recorded (add a `check` row to known_cves.tsv)")
            continue
        age = (today - datetime.date.fromisoformat(c[0])).days
        if age < 0 or age > MAX_CHECK_AGE_DAYS:
            errs.append(f"{comp} {ver}: CVE check of {c[0]} is {age} days old (limit {MAX_CHECK_AGE_DAYS})")
    errs += [f"{comp} {ver}: CVE check of a version that is not pinned" for comp, ver in sorted(set(checks) - set(comps))]
    return errs


def report(root, manifest, vendor, cves, quiet=False, patched=()):
    """Print every pin; return the CVE findings."""
    out = print if not quiet else (lambda *a: None)
    for t in manifest.get("trees", []):
        sub = os.path.join(root, "third_party", t["name"])
        date = git(sub, "log", "-1", "--format=%cs") if os.path.exists(os.path.join(sub, ".git")) else None
        out(f"{t['name']:<10} {t['version'] or 'commit':<10} {t['commit'][:12]}  pinned {t['pinned']}"
            + (f"  upstream commit {date}" if date else "") + f"  {t['upstream']}")
    for p in manifest.get("packages", []):
        out(f"{p['name']:<10} {p['version']:<10} {len(p['files'])} files  pinned {p['pinned']}  {p['upstream']}")
    out(f"vendored crates: {len(vendor)} (third_party/VENDOR_PIN)")
    out(f"patched crates: {len(patched)} (third_party/patches)")
    found = []
    for comp, ver in components(manifest, vendor, patched):
        for c, cid, fixed, summary in cves:
            if c == comp and affected(ver, fixed):
                found.append(f"{comp} {ver}: {cid} fixed in {fixed}: {summary}")
    return found


def run(root, cves_path, quiet=False, today=None):
    manifest = json.load(open(os.path.join(root, "third_party", "MANIFEST.json")))
    vendor, errs = parse_vendor_pin(os.path.join(root, "third_party", "VENDOR_PIN"))
    patched, e1 = parse_patches(root)
    cves, e2 = parse_cves(cves_path)
    checks, e3 = parse_checks(cves_path)
    errs += e1 + e2 + e3 + check_manifest(root, manifest) + check_packages(root, manifest)
    errs += check_ages(components(manifest, vendor, patched), checks, today or datetime.date.today())
    accepted = deny_ignores(root)
    for x in report(root, manifest, vendor, cves, quiet, patched):
        if x.split(": ", 2)[1].split()[0] in accepted:
            if not quiet:
                print(f"accepted in deny.toml: {x}")
        else:
            errs.append(f"CVE {x}")
    return errs


def self_test():
    import tempfile
    assert vkey("1_36_1") == (1, 36, 1) and vkey("v10.8.5-binary") == (10, 8, 5) and vkey("2026.10") == (2026, 10)
    assert vkey("1.9") < vkey("1.10") and vkey("x") is None
    assert affected("0.9.2", "0.8.6,0.9.3,0.10.1") and not affected("0.8.8", "0.8.6,0.9.3,0.10.1")
    assert not affected("0.10.3", "0.8.6,0.9.3,0.10.1") and affected("0.7.9", "0.8.6,0.9.3,0.10.1")
    assert not affected("0.9.3", "0.6.2") and affected("0.6.1", "0.6.2") and affected("0.5.9", "0.6.2")
    assert affected("4.1.3", "5.1.0") and not affected("1.13.1", "1.5.5") and not affected("1.37.0", "1.37.0")
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "pin")
        open(p, "w").write("a 1.0.0 " + "0" * 64 + "\nb 2.0 " + "1" * 64 + " pruned\nb 2.0 " + "1" * 64 + "\nc 1 zz\n")
        pins, errs = parse_vendor_pin(p)
        assert pins == [("a", "1.0.0"), ("b", "2.0"), ("b", "2.0")] and len(errs) == 2, (pins, errs)
        c = os.path.join(d, "cves")
        open(c, "w").write("limine\tCVE-X\t11.5.0\tsample\ncrate:a\tCVE-Y\t1.0.0\tfixed here\nbad line\n")
        rows, errs = parse_cves(c)
        assert len(rows) == 2 and len(errs) == 1
        man = {"trees": [{"name": "limine", "version": "11.4.1", "commit": "0" * 40, "pinned": "2026-01-01", "upstream": "u"}]}
        found = report(d, man, [("a", "1.0.0")], rows, quiet=True)
        assert found == ["limine 11.4.1: CVE-X fixed in 11.5.0: sample"], found
        pkg = {"name": "p", "version": "1.2.0", "archive_sha256": "0" * 64, "pinned": "2026-01-01", "upstream": "u",
               "files": {"a.py": hashlib.sha256(b"a").hexdigest()}}
        os.makedirs(os.path.join(d, "third_party/p/__pycache__"))
        for name in ("a.py", "__pycache__/a.pyc"):
            open(os.path.join(d, "third_party/p", name), "w").write("a")
        assert check_packages(d, {"packages": [pkg]}) == []
        assert report(d, {"packages": [pkg]}, [], [("p", "CVE-Z", "1.3", "s")], quiet=True) == ["p 1.2.0: CVE-Z fixed in 1.3: s"]
        open(os.path.join(d, "third_party/p/a.py"), "a").write("x")
        open(os.path.join(d, "third_party/p/b.py"), "w").write("b")
        errs = check_packages(d, {"packages": [dict(pkg, version="x", files={**pkg["files"], "c.py": "0" * 64})]})
        assert len(errs) == 4 and [w for w in ("version", "b.py", "a.py has", "c.py is missing") if not any(w in e for e in errs)] == [], errs
        open(c, "w").write("busybox\tCVE-X\t1.37.0\tsample\ncrate:a\tCVE-Y\t1.0.0\tfixed here\nbad line\n"
                           "crate:a\tRUSTSEC-2026-0001\t0.9.0,1.0.1\taccepted\n"
                           "check\tbusybox\t1.36.1\t2026-01-01\tNVD\ncheck\tcrate:a\t1.0.0\t2025-09-01\tRustSec\n"
                           "check\tcrate:z\t1.0.0\t2026-01-01\tRustSec\ncheck\tx\t1\t26-1-1\tbad\ncheck\ty\t1\t2026-01-01\t \n")
        rows, errs = parse_cves(c)
        assert len(rows) == 3 and len(errs) == 1, (rows, errs)
        checks, errs = parse_checks(c)
        assert len(checks) == 3 and len(errs) == 2, (checks, errs)
        man = {"trees": [{"name": "busybox", "version": "1.36.1", "commit": "0" * 40, "pinned": "2026-01-01", "upstream": "u"},
                         {"name": "untagged", "version": None, "commit": "ab" * 20, "pinned": "2026-01-01", "upstream": "u"}]}
        comps = components(man, [("a", "1.0.0")])
        assert comps == [("busybox", "1.36.1"), ("untagged", "abababababab"), ("crate:a", "1.0.0")], comps
        found = report(d, man, [("a", "1.0.0")], rows, quiet=True)
        assert found == ["busybox 1.36.1: CVE-X fixed in 1.37.0: sample",
                         "crate:a 1.0.0: RUSTSEC-2026-0001 fixed in 0.9.0,1.0.1: accepted"], found
        ages = check_ages(comps, checks, datetime.date(2026, 3, 1))
        assert ages == ["untagged abababababab: no CVE check recorded (add a `check` row to known_cves.tsv)",
                        "crate:a 1.0.0: CVE check of 2025-09-01 is 181 days old (limit 90)",
                        "crate:z 1.0.0: CVE check of a version that is not pinned"], ages
        bb = [("busybox", "1.36.1")]
        one = {bb[0]: checks[bb[0]]}
        assert check_ages(bb, one, datetime.date(2026, 4, 1)) == [], "day 90 refused"
        assert check_ages(bb, one, datetime.date(2026, 4, 2)), "canary: day 91 accepted"
        assert check_ages(bb, one, datetime.date(2025, 12, 31)), "canary: future check accepted"
        assert check_ages([("busybox", "1.37.0")], one, datetime.date(2026, 1, 2)), "canary: a bump keeps the old check"
        open(os.path.join(d, "deny.toml"), "w").write('[advisories]\nignore = [\n  { id = "RUSTSEC-2026-0001", reason = "r" },\n]\n')
        assert deny_ignores(d) == {"RUSTSEC-2026-0001"}
        for name, text in (("pa", '[package]\nname = "pa"\nversion = "0.2.0"\n[dependencies]\nversion = "9.9.9"\n'),
                           ("pb", '[package]\nname = "pb"\nversion.workspace = true\n'), ("pc", None)):
            os.makedirs(os.path.join(d, "third_party/patches", name))
            if text:
                open(os.path.join(d, "third_party/patches", name, "Cargo.toml"), "w").write(text)
        patched, errs = parse_patches(d)
        assert patched == [("pa", "0.2.0")] and len(errs) == 2, (patched, errs)
        assert components({}, [("pa", "0.2.0")], patched) == [("crate:pa", "0.2.0")], "a crate in both lists twice"
        flaw = [("crate:pa", "RUSTSEC-2026-0002", "0.2.1", "flaw in the patched crate")]
        assert report(d, {}, [], flaw, quiet=True, patched=patched), "canary: a flaw of a patched crate unreported"
        assert check_ages(components({}, [], patched), {}, datetime.date(2026, 1, 2)), "canary: a patched crate never checked"
    print("third_party_versions self-test ok")


def main(argv):
    if "--self-test" in argv:
        self_test()
        return 0
    cves = os.path.join(ROOT, "third_party", "known_cves.tsv")
    if "--cves" in argv:
        cves = argv[argv.index("--cves") + 1]
    errs = run(ROOT, cves, "--quiet" in argv)
    for e in errs:
        print(f"[PIN] {e}")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
