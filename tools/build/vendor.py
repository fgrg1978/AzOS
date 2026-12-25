#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""One-crate change of the vendored registry tree, offline (Documentation/building.md).

  vendor.py add CRATE VERSION FILE.crate                 then: userspace/lib/tls-probe/vendor.py check
  vendor.py bump CRATE VERSION FILE.crate [--from OLD]   then: userspace/lib/tls-probe/vendor.py check
  vendor.py --self-test
"""

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = azos_tools.ROOT
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
VERSION_RE = re.compile(r"^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$")
KEY_FILE_RE = re.compile(r"\.(pem|key)$")
GIT_FILES = (".gitignore", ".gitattributes")


class Refused(Exception):
    pass


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def tree_hashes(top, skip=()):
    out = {}
    for d, dirs, files in os.walk(top):
        dirs[:] = [x for x in dirs if os.path.relpath(os.path.join(d, x), top) not in skip]
        for f in files:
            with open(os.path.join(d, f), "rb") as fh:
                out[os.path.relpath(os.path.join(d, f), top)] = sha256(fh.read())
    return out


def package_id(path):
    """(name, version) of the [package] table of the Cargo.toml at `path`, or None."""
    if not os.path.isfile(path):
        return None
    with open(path) as fh:
        m = re.search(r"^\[package\]\n(.*?)(?=^\[|\Z)", fh.read(), re.M | re.S)
    vals = [re.search(r'^%s = "([^"]*)"' % k, m.group(1), re.M) if m else None for k in ("name", "version")]
    return tuple(v.group(1) if v else None for v in vals)


def stage_source(src, crate, version, stage):
    """Unpack the .crate file `src` into `stage`; returns its SHA-256, the crates.io checksum, and the key files left out:
    they are test data of the crate, and the tree takes no new key material. The crate's git files stay out too, as in
    `cargo vendor`: they would hide files of the checksum list from this repository."""
    with open(src, "rb") as fh:
        blob = fh.read()
    top, files, left_out = "%s-%s/" % (crate, version), {}, []
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tar:
        for m in tar.getmembers():
            rel = m.name[len(top):] if m.name.startswith(top) else ""
            dest = os.path.realpath(os.path.join(stage, rel))
            if (not m.isfile() or rel != os.path.normpath(rel) or rel == ".cargo-checksum.json"
                    or not dest.startswith(os.path.realpath(stage) + os.sep) or os.path.lexists(dest)):
                raise Refused("%s: member %s is not a file under %s" % (src, m.name, top))
            if os.path.basename(rel) in GIT_FILES:
                continue
            if KEY_FILE_RE.search(rel):
                left_out.append(rel)
                continue
            data = tar.extractfile(m).read()
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "wb") as fh:
                fh.write(data)
            os.chmod(dest, os.stat(dest).st_mode | (m.mode & 0o111))
            files[rel] = sha256(data)
    got = package_id(os.path.join(stage, "Cargo.toml"))
    if got != (crate, version):
        raise Refused("%s: the package is %s, not %s %s" % (src, got, crate, version))
    with open(os.path.join(stage, ".cargo-checksum.json"), "x") as fh:
        json.dump({"files": files, "package": sha256(blob)}, fh, sort_keys=True)
    return sha256(blob), left_out


def read_pin(root, version):
    """(vendor directory, pin path, pin text, pinned rows), once `version` is well formed."""
    vendor, pin = os.path.join(root, "third_party", "vendor"), os.path.join(root, "third_party", "VENDOR_PIN")
    if not VERSION_RE.match(version):
        raise Refused("version %r is not MAJOR.MINOR.PATCH[-PRE]" % version)
    with open(pin) as fh:
        pin_text = fh.read()
    return vendor, pin, pin_text, [ln.split() for ln in pin_text.splitlines() if ln.strip() and not ln.startswith("#")]


def add(root, crate, version, src):
    """A package the tree does not hold, beside any other version of it; returns (directory, checksum, key files left out).
    The versions already there keep their directories, and no lockfile changes: its consumer writes its own."""
    vendor, pin, pin_text, lines = read_pin(root, version)
    if any(p[:2] == [crate, version] for p in lines):
        raise Refused("%s %s is already pinned in %s" % (crate, version, pin))
    dirs = {package_id(os.path.join(vendor, d, "Cargo.toml")): d for d in os.listdir(vendor)}
    if sorted(map(tuple, (p[:2] for p in lines))) != sorted(k for k in dirs if k):
        raise Refused("%s and %s differ: check the tree first" % (vendor, pin))
    name = crate if not os.path.lexists(os.path.join(vendor, crate)) else "%s-%s" % (crate, version)
    if os.path.lexists(os.path.join(vendor, name)):
        raise Refused("destination already exists: " + name)
    stage = tempfile.mkdtemp(prefix="vendor-add-")
    try:
        new_sum, left_out = stage_source(src, crate, version, os.path.join(stage, "pkg"))
        before = tree_hashes(vendor)
        shutil.move(os.path.join(stage, "pkg"), os.path.join(vendor, name))
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    dirs[(crate, version)] = name
    rows = sorted(lines + [[crate, version, new_sum]], key=lambda p: dirs[tuple(p[:2])])
    with open(pin, "w") as fh:
        fh.writelines(ln for ln in pin_text.splitlines(keepends=True) if ln.startswith("#") or not ln.strip())
        fh.writelines(" ".join(p) + "\n" for p in rows)
    if tree_hashes(vendor, skip=(name,)) != before:
        raise Refused("another vendored package changed: the tree needs review")
    return name, new_sum, left_out


def bump(root, crate, version, src, old=None):
    """Everything is checked before the first write; returns (old version, new checksum, locks edited, key files left out)."""
    vendor, pin, pin_text, lines = read_pin(root, version)
    mine = [p for p in lines if p[0] == crate and (old is None or p[1] == old)]
    if len(mine) != 1:
        raise Refused("%s %s: pinned %d times in %s%s" % (crate, old or "", len(mine), pin,
                                                          "; name one with --from" if mine else ""))
    _, old, old_sum = mine[0][:3]
    if len(mine[0]) > 3:
        raise Refused("%s %s is pruned: regenerate the tree instead" % (crate, old))
    new_key, old_key = (tuple(int(x) for x in v.split("-")[0].split(".")) for v in (version, old))
    if new_key <= old_key or any(p[0] == crate and p[1] == version for p in lines):
        raise Refused("%s %s is not newer than the pinned %s" % (crate, version, old))
    names = [n for n in (crate, "%s-%s" % (crate, old))
             if package_id(os.path.join(vendor, n, "Cargo.toml")) == (crate, old)]
    if not names:
        raise Refused("%s %s has no directory under %s" % (crate, old, vendor))
    new_name = crate if names[0] == crate else "%s-%s" % (crate, version)
    if new_name != names[0] and os.path.lexists(os.path.join(vendor, new_name)):
        raise Refused("destination already exists: " + new_name)
    head = '[[package]]\nname = "%s"\nversion = "%s"\nsource = "%s"\nchecksum = "' % (crate, old, REGISTRY)
    locks = {}
    tracked = subprocess.run(["git", "-C", root, "ls-files", "-z", "*Cargo.lock"], check=True,
                             capture_output=True, text=True).stdout.split("\0")
    for rel in (p for p in tracked if p and not p.startswith("third_party/vendor/")):
        with open(os.path.join(root, rel)) as fh:
            t = fh.read()
        if head in t and t.count(head + old_sum + '"\n') != 1:
            raise Refused("%s pins %s %s with another checksum than %s" % (rel, crate, old, pin))
        if head in t:
            locks[rel] = t
    stage = tempfile.mkdtemp(prefix="vendor-bump-")
    try:
        new_sum, left_out = stage_source(src, crate, version, os.path.join(stage, "pkg"))
        before = tree_hashes(vendor, skip=(names[0],))
        shutil.rmtree(os.path.join(vendor, names[0]))
        shutil.move(os.path.join(stage, "pkg"), os.path.join(vendor, new_name))
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    with open(pin, "w") as fh:
        for line in pin_text.splitlines(keepends=True):
            fh.write("%s %s %s\n" % (crate, version, new_sum) if line.split() == mine[0] else line)
    for rel, t in locks.items():
        t = t.replace(head + old_sum, head.replace('version = "%s"' % old, 'version = "%s"' % version) + new_sum)
        for tail in ('"', " (%s)" % REGISTRY):
            t = t.replace('"%s %s%s' % (crate, old, tail), '"%s %s%s' % (crate, version, tail))
        with open(os.path.join(root, rel), "w") as fh:
            fh.write(t)
    if tree_hashes(vendor, skip=(new_name,)) != before:
        raise Refused("another vendored package changed: the tree needs review")
    return old, new_sum, sorted(locks), left_out


def self_test():
    bad = []
    with tempfile.TemporaryDirectory() as d:
        root = os.path.join(d, "repo")

        def put(rel, text):
            os.makedirs(os.path.dirname(os.path.join(d, rel)), exist_ok=True)
            with open(os.path.join(d, rel), "w") as fh:
                fh.write(text)
            return os.path.join(d, rel)
        def toml(name, ver):
            return '[package]\nname = "%s"\nversion = "%s"\n\n[dependencies]\n' % (name, ver)
        def tarball(name, files, top="alpha-1.0.1/"):
            with tarfile.open(os.path.join(d, name), "w:gz") as tar:
                for rel, text in files.items():
                    ti = tarfile.TarInfo(top + rel)
                    ti.size = len(text)
                    tar.addfile(ti, io.BytesIO(text.encode()))
            return os.path.join(d, name)
        sums = {"alpha": "a" * 64, "beta": "b" * 64, "beta-1.9.0": "c" * 64}
        for name, ver in (("alpha", "1.0.0"), ("beta", "2.1.0"), ("beta-1.9.0", "1.9.0")):
            put("repo/third_party/vendor/%s/Cargo.toml" % name, toml(name.split("-")[0], ver))
            put("repo/third_party/vendor/%s/src/lib.rs" % name, "// %s\n" % name)
        put("repo/third_party/vendor/gamma/Cargo.toml", toml("gamma", "0.1.0"))
        put("repo/third_party/VENDOR_PIN", "# pin\nalpha 1.0.0 %s\nbeta 2.1.0 %s\nbeta 1.9.0 %s\n"
            "gamma 0.1.0 %s pruned\n" % (sums["alpha"], sums["beta"], sums["beta-1.9.0"], "f" * 64))
        lock = "".join('[[package]]\nname = "%s"\nversion = "%s"\nsource = "%s"\nchecksum = "%s"\n\n'
                       % (n, v, REGISTRY, sums[n]) for n, v in (("alpha", "1.0.0"), ("beta", "2.1.0")))
        lock += '[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = [\n "alpha 1.0.0",\n "beta",\n]\n'
        app_lock = "third_party/ports/app/Cargo.lock"
        put("repo/" + app_lock, lock)
        put("repo/other/Cargo.lock", lock.split("\n\n")[1].replace(sums["beta"], "d" * 64))
        subprocess.run("git init -q && git add -A", shell=True, cwd=root, check=True)
        good = tarball("good.crate", {"Cargo.toml": toml("alpha", "1.0.1"), "src/lib.rs": "// new\n"})
        wrong = tarball("wrong.crate", {"Cargo.toml": toml("alpha", "1.0.2")})
        evil = tarball("evil.crate", {"Cargo.toml": toml("alpha", "1.0.1"), "../../x": "x"})
        snapshot = tree_hashes(root, skip=(".git",))
        for why, args in (("pinned 0 times", ("nope", "1.0.1", good)), ("MAJOR", ("alpha", "1.0", good)),
                          ("not newer", ("alpha", "0.9.9", good)), ("pruned", ("gamma", "0.2.0", good)),
                          ("the package is", ("alpha", "1.0.1", wrong)), ("not a file under", ("alpha", "1.0.1", evil)),
                          ("--from", ("beta", "2.2.0", good)), ("another checksum", ("beta", "2.2.0", good, "2.1.0"))):
            try:
                bump(root, *args)
                bad.append("canary: %s accepted" % why)
            except Refused as e:
                if why not in str(e):
                    bad.append("canary: %s refused for another reason: %s" % (why, e))
            if tree_hashes(root, skip=(".git",)) != snapshot:
                bad.append("canary: refused %s changed the tree" % why)
        with open(good, "rb") as fh:
            want = sha256(fh.read())
        got = bump(root, "alpha", "1.0.1", good)
        after = tree_hashes(root, skip=(".git",))
        snapshot.update({"third_party/vendor/alpha/src/lib.rs": sha256(b"// new\n")})
        changed = sorted(k for k in set(after) | set(snapshot) if after.get(k) != snapshot.get(k))
        if got != ("1.0.0", want, [app_lock], []) or changed != [
                "third_party/VENDOR_PIN", app_lock, "third_party/vendor/alpha/.cargo-checksum.json",
                "third_party/vendor/alpha/Cargo.toml"]:
            bad.append("canary: the bump touched more or less than one package: %r %r" % (got, changed))
        bumped = lock.replace('"1.0.0"', '"1.0.1"').replace("alpha 1.0.0", "alpha 1.0.1").replace(sums["alpha"], want)
        with open(os.path.join(root, "third_party/vendor/alpha/.cargo-checksum.json")) as fh:
            files = {"Cargo.toml": sha256(toml("alpha", "1.0.1").encode()), "src/lib.rs": sha256(b"// new\n")}
            if json.load(fh) != {"files": files, "package": want}:
                bad.append("incorrect cargo package or file checksums")
        with open(os.path.join(root, "third_party/VENDOR_PIN")) as fh, open(os.path.join(root, app_lock)) as lk:
            if "alpha 1.0.1 %s\nbeta 2.1.0" % want not in fh.read() or lk.read() != bumped:
                bad.append("pin line or lock not bumped")
        snapshot = tree_hashes(root, skip=(".git",))
        second = tarball("second.crate", {"Cargo.toml": toml("beta", "3.0.0"), "src/lib.rs": "//\n", "tests/a.pem": "x",
                                          ".gitignore": "src\n"}, "beta-3.0.0/")
        first = tarball("first.crate", {"Cargo.toml": toml("delta", "0.1.0")}, "delta-0.1.0/")
        put("repo/third_party/vendor/beta-4.0.0/x", "x")
        taken = tree_hashes(root, skip=(".git",))
        for why, args in (("already pinned", ("beta", "2.1.0", second)), ("MAJOR", ("delta", "0.1", first)),
                          ("the package is", ("alpha", "1.0.1-a", tarball("odd.crate", {"Cargo.toml": toml("alpha", "2.0.0")},
                                                                         "alpha-1.0.1-a/"))),
                          ("not a file under", ("delta", "0.2.0", first)), ("already exists", ("beta", "4.0.0", second))):
            try:
                add(root, *args)
                bad.append("canary: add with %s accepted" % why)
            except Refused as e:
                if why not in str(e):
                    bad.append("canary: add with %s refused for another reason: %s" % (why, e))
            if tree_hashes(root, skip=(".git",)) != taken:
                bad.append("canary: a refused add with %s changed the tree" % why)
        shutil.rmtree(os.path.join(root, "third_party/vendor/beta-4.0.0"))
        names = [add(root, "delta", "0.1.0", first)[::2], add(root, "beta", "3.0.0", second)[::2]]
        after = tree_hashes(root, skip=(".git",))
        changed = sorted(k for k in set(after) | set(snapshot) if after.get(k) != snapshot.get(k))
        if names != [("delta", []), ("beta-3.0.0", ["tests/a.pem"])] or changed != [
                "third_party/VENDOR_PIN", "third_party/vendor/beta-3.0.0/.cargo-checksum.json",
                "third_party/vendor/beta-3.0.0/Cargo.toml", "third_party/vendor/beta-3.0.0/src/lib.rs",
                "third_party/vendor/delta/.cargo-checksum.json", "third_party/vendor/delta/Cargo.toml"]:
            bad.append("canary: add touched more or less than its packages: %r %r" % (names, changed))
        with open(os.path.join(root, "third_party/VENDOR_PIN")) as fh:
            order = [ln.split()[:2] for ln in fh.read().splitlines()]
        if order != [["#", "pin"], ["alpha", "1.0.1"], ["beta", "2.1.0"], ["beta", "1.9.0"], ["beta", "3.0.0"],
                     ["delta", "0.1.0"], ["gamma", "0.1.0"]]:
            bad.append("the pin does not list the tree in directory order: %r" % order)
    for b in bad:
        print("vendor self-test: FAIL " + b)
    print("vendor self-test: " + ("%d failure(s)" % len(bad) if bad else "ok"))
    return 1 if bad else 0


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    ap = argparse.ArgumentParser(prog="vendor.py", description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("verb", choices=["add", "bump"])
    for name in ("crate", "version", "crate_file"):
        ap.add_argument(name)
    ap.add_argument("--from", dest="old")
    a = ap.parse_args(argv)
    if a.verb == "add" and a.old:
        ap.error("--from belongs to bump")
    try:
        if a.verb == "add":
            name, new_sum, left_out = add(ROOT, a.crate, a.version, a.crate_file)
            print("vendor add: %s %s in %s (%s)" % (a.crate, a.version, name, new_sum))
        else:
            old, new_sum, locks, left_out = bump(ROOT, a.crate, a.version, a.crate_file, a.old)
            print("vendor bump: %s %s -> %s (%s); locks: %s" % (a.crate, old, a.version, new_sum,
                                                                " ".join(locks) or "none"))
    except (Refused, OSError, tarfile.TarError) as e:
        print("vendor %s: refused: %s" % (a.verb, e))
        return 1
    if left_out:
        print("vendor %s: key files left out: %s" % (a.verb, " ".join(left_out)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
