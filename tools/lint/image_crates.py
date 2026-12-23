#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The third-party crates an AzOS image carries, for its notice file (spdx_headers.py --notices).

`for_images` follows the lockfile of each named program (its directory under userspace/) and the
kernel's; `for_any` follows every lockfile an image's code is built from. Both leave out what an
image never holds: development and build dependencies, procedural macros, and a dependency whose
`cfg` or target triple no AzOS target satisfies. What a `cfg` leaves open (a feature, the
architecture) counts as satisfied, so a doubt adds a notice and never drops one.

Usage: python3 tools/lint/image_crates.py --self-test"""
import glob
import os
import re
import sys
import tomllib

THIRD_PARTY = re.compile(r"^third_party/(?:vendor|ports|patches)/[^/]+/Cargo\.toml$")
NOT_ON_AN_IMAGE = ("tests/", "tools/", "third_party/vendor/")
KERNEL = "kernel"
TARGET_OS = ("azos", "none")
CFG = {"target_os": TARGET_OS, "target_family": (), "target_env": ("",), "target_vendor": ("unknown",),
       "target_endian": ("little",), "target_arch": ("x86_64", "aarch64", "riscv64", "riscv32")}
CFG_OFF = {"unix", "windows", "miri", "test"}
TOKEN = re.compile(r'\s*(?:([A-Za-z_]\w*)\s*(?:=\s*"([^"]*)")?|([(),]))')


def cfg_holds(expr):
    """-> True, False, or None when the expression depends on what a target does not fix."""
    toks = [m.groups() for m in TOKEN.finditer(expr)]
    pos = 0

    def term():
        nonlocal pos
        name, value, _ = toks[pos]
        pos += 1
        if pos < len(toks) and toks[pos][2] == "(" and value is None:
            pos += 1
            args = []
            while toks[pos][2] != ")":
                if toks[pos][2] == ",":
                    pos += 1
                    continue
                args.append(term())
            pos += 1
            if name == "not":
                return None if args[0] is None else not args[0]
            stop = name == "any"
            return stop if stop in args else None if None in args else not stop
        if value is None:
            return False if name in CFG_OFF else None
        if name not in CFG:
            return None
        return None if value in CFG[name] and len(CFG[name]) > 1 else value in CFG[name]
    return term()


def target_holds(target):
    m = re.fullmatch(r"cfg\((.*)\)", target.strip(), re.S)
    if m:
        return cfg_holds(m.group(1)) is not False
    return any(f"-{o}" in target for o in TARGET_OS)


def linked_names(manifest):
    """The package names a manifest's own code links on an AzOS target."""
    tables = [manifest.get("dependencies", {})]
    tables += [t.get("dependencies", {}) for name, t in manifest.get("target", {}).items() if target_holds(name)]
    return {(spec.get("package", key) if isinstance(spec, dict) else key) for t in tables for key, spec in t.items()}


class Tree:
    """The manifests and lockfiles among `files` (paths under `root`); `library` is the toolchain's
    library source, as an absolute path."""

    def __init__(self, root, files, library):
        self.root, self.library, self.vendored, self.own, self.locks = root, library, {}, {}, {}
        for f in files:
            if f.endswith("Cargo.toml") and (THIRD_PARTY.match(f) or not f.startswith(NOT_ON_AN_IMAGE)):
                m = self.load(f)
                pkg = m.get("package", {})
                if THIRD_PARTY.match(f):
                    self.vendored[pkg["name"], pkg["version"]] = (os.path.dirname(f), m)
                elif pkg:
                    self.own.setdefault(pkg["name"], (os.path.dirname(f), m))
            elif f.endswith("Cargo.lock") and not f.startswith("third_party/vendor/"):
                self.locks[os.path.dirname(f)] = self.load(f).get("package", [])

    def load(self, rel):
        with open(os.path.join(self.root, rel), "rb") as fh:
            return tomllib.load(fh)

    def closure(self, packages, roots, own=None):
        """The third-party directories that `roots` (names) link, by the lockfile `packages`.
        `own` holds the manifests of its path packages. A package without a manifest links all
        its lockfile entry names."""
        own, by_name = self.own if own is None else own, {}
        for p in packages:
            by_name.setdefault(p["name"], []).append(p)
        todo = [p for r in roots for p in by_name.get(r, ())]
        seen, out = set(), set()
        while todo:
            p = todo.pop()
            if (p["name"], p["version"]) in seen:
                continue
            seen.add((p["name"], p["version"]))
            d, m = self.vendored.get((p["name"], p["version"]), (None, None))
            m = m or own.get(p["name"], (None, None))[1]
            if m and m.get("lib", {}).get("proc-macro"):
                continue
            if d:
                out.add(d)
            names = linked_names(m) if m else None
            for dep in p.get("dependencies", ()):
                name, _, version = dep.partition(" ")
                if names is None or name in names:
                    todo += [q for q in by_name.get(name, ()) if not version or q["version"] == version.split(" ")[0]]
        return out

    def std_crates(self):
        """What the standard library links, by the lockfile of the toolchain's library source."""
        own = {}
        for path in glob.glob(os.path.join(self.library, "*", "Cargo.toml")):
            m = self.load(path)
            if "package" in m:
                own[m["package"]["name"]] = (path, m)
        return self.closure(self.load(os.path.join(self.library, "Cargo.lock"))["package"], ["std"], own)

    def for_any(self):
        """What some AzOS image can carry."""
        out = self.std_crates()
        for d, packages in self.locks.items():
            if not (d + "/").startswith(NOT_ON_AN_IMAGE):
                out |= self.closure(packages, [p["name"] for p in packages if "source" not in p and
                                               self.vendored.get((p["name"], p["version"]), (d,))[0] == d])
        return out

    def for_images(self, images, program_dirs):
        """What the kernel and the programs `images` (NAME.ELF) link; `program_dirs` gives each
        one's directory. A program this tree has no crate for makes it `for_any`."""
        out = self.closure(self.locks[""], [self.load(f"{KERNEL}/Cargo.toml")["package"]["name"]])
        for image in images:
            d = program_dirs.get(image)
            if d not in self.locks:
                return self.for_any()
            out |= self.closure(self.locks[d], [self.load(f"{d}/Cargo.toml")["package"]["name"]])
            if self.uses_std(d):
                out |= self.std_crates()
        return out

    def uses_std(self, d):
        """A program whose root file says no `no_std` for AzOS."""
        bins = [b["path"] for b in self.load(f"{d}/Cargo.toml").get("bin", ()) if "path" in b]
        for rel in bins or ["src/main.rs"]:
            path = os.path.join(self.root, d, rel)
            if not os.path.isfile(path):
                return True
            with open(path, encoding="utf-8") as fh:
                if not re.search(r"^#!\[(?:no_std|cfg_attr\(.*\bno_std\))\]", fh.read(), re.M):
                    return True
        return False


def self_test():
    bad = []
    for expr, want in [("unix", False), ("windows", False), ("not(windows)", True), ('target_os = "linux"', False),
                       ('any(unix, target_os = "wasi")', False), ('all(not(unix), feature = "x")', None),
                       ('any(target_os = "linux", rustix_use_libc)', None), ('all(target_os = "linux", foo)', False),
                       ('target_os = "azos"', None), ('not(all(target_os = "linux", any(a, b)))', True),
                       ('target_arch = "aarch64"', None), ('target_arch = "wasm32"', False)]:
        if cfg_holds(expr) is not want:
            bad.append(f"cfg({expr}) is {cfg_holds(expr)}, not {want}")
    if target_holds("x86_64-pc-windows-gnu") or not target_holds("aarch64-unknown-azos"):
        bad.append("a target triple")
    import tempfile
    lock = "version = 4\n"

    def pkg(name, deps=(), source=True):
        return (f'[[package]]\nname = "{name}"\nversion = "1.0.0"\n' + ('source = "registry+x"\n' if source else "")
                + (f"dependencies = [{', '.join(chr(34) + d + chr(34) for d in deps)}]\n" if deps else "")) + "\n"

    def crate(name, body=""):
        return f'[package]\nname = "{name}"\nversion = "1.0.0"\n{body}'
    files = {
        "kernel/Cargo.toml": crate("k", '[dependencies]\nhash = "1"\n[dev-dependencies]\nharness = "1"\n'),
        "Cargo.lock": lock + pkg("k", ["hash", "harness"], False) + pkg("hash", ["derive", "cpu"]) + pkg("harness")
        + pkg("derive") + pkg("cpu"),
        "userspace/services/rg/Cargo.toml": crate("rg", '[dependencies]\nio = "1"\n'),
        "userspace/services/rg/Cargo.lock": lock + pkg("rg", ["io"], False) + pkg("io", ["raw-linux", "winio"])
        + pkg("raw-linux") + pkg("winio"),
        "userspace/services/rg/src/main.rs": "#![no_std]\n",
        "userspace/services/big/Cargo.toml": crate("big"),
        "userspace/services/big/Cargo.lock": lock + pkg("big", (), False),
        "userspace/services/big/src/main.rs": "// no_std is off\nfn main() {}\n",
        "tests/host/t/Cargo.toml": crate("t", '[dependencies]\nraw-linux = "1"\n'),
        "tests/host/t/Cargo.lock": lock + pkg("t", ["raw-linux"], False) + pkg("raw-linux"),
        "third_party/vendor/hash/Cargo.toml": crate(
            "hash", '[dependencies]\nderive = "1"\n[target.\'cfg(target_arch = "aarch64")\'.dependencies.cpu]\nversion = "1"\n'),
        "third_party/vendor/derive/Cargo.toml": crate("derive", "[lib]\nproc-macro = true\n"),
        "third_party/vendor/io/Cargo.toml": crate(
            "io", '[target.\'cfg(target_os = "linux")\'.dependencies.raw]\npackage = "raw-linux"\nversion = "1"\n'
                  '[target."cfg(windows)".dependencies.winio]\nversion = "1"\n'),
        "library/std/Cargo.toml": crate(
            "std", '[dependencies]\nunwind = "1"\n[target.\'cfg(target_os = "xous")\'.dependencies]\nxous = "1"\n'),
        "library/Cargo.lock": lock + pkg("std", ["unwind", "xous"], False) + pkg("unwind", ["demangle"]) + pkg("xous")
        + pkg("demangle"),
        "third_party/vendor/unwind/Cargo.toml": crate("unwind", '[dependencies]\ndemangle = "1"\n'),
    }
    files.update({f"third_party/vendor/{n}/Cargo.toml": crate(n) for n in
                  ("harness", "cpu", "raw-linux", "winio", "xous", "demangle")})
    with tempfile.TemporaryDirectory() as root:
        for rel, text in files.items():
            os.makedirs(os.path.dirname(os.path.join(root, rel)) or root, exist_ok=True)
            with open(os.path.join(root, rel), "w", encoding="utf-8") as fh:
                fh.write(text)
        t = Tree(root, sorted(f for f in files if not f.startswith("library/")), os.path.join(root, "library"))
        dirs = {"RG.ELF": "userspace/services/rg", "BIG.ELF": "userspace/services/big"}

        def names(s):
            return sorted(os.path.basename(d) for d in s)
        every = ["cpu", "demangle", "hash", "io", "unwind"]
        for what, got, want in [("no program", t.for_images([], dirs), ["cpu", "hash"]),
                                ("RG.ELF", t.for_images(["RG.ELF"], dirs), ["cpu", "hash", "io"]),
                                ("a std program", t.for_images(["BIG.ELF"], dirs), ["cpu", "demangle", "hash", "unwind"]),
                                ("an unknown program", t.for_images(["X.ELF"], dirs), every),
                                ("any image", t.for_any(), every)]:
            if names(got) != want:
                bad.append(f"{what}: {names(got)}, not {want}")
    if bad:
        print("image_crates self-test: " + "; ".join(bad))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(self_test())
