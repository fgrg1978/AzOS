#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The ring-3 programs that use std, and a type-check of each for its own system.

    std_programs.py --list                     <directory> TAB vendored|plain, one program a line
    std_programs.py --isa ISA --kconfig FILE --target-dir DIR [--sdk DIR] <directory>...|--all

Which programs, and which of them take crates.io from third_party/vendor, is read from the rules in mk/ that run
tools/build/sdk_cargo.py; a program with std that no rule builds is red. The check runs through sdk_cargo.py too.
`cargo check` for the host is not that check: it reads another `sys`, and the bare target's own build of `core` meets the
installed one (E0152), which stops the compiler before the program's own errors.
Exit 0 checked, 1 a program has an error or was not checked, 2 usage, 3 a directory is no such program (no rule builds it).
"""
import argparse
import glob
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = os.path.realpath(azos_tools.ROOT)
RUNS_SDK = re.compile(r"\$\(SDK_(?:BUILD|CARGO)_")
MANIFEST = re.compile(r"--manifest-path (\S+)/Cargo\.toml")
TWICE = "error[E0152]"


def programs(root=ROOT):
    """{directory: does it take crates.io from third_party/vendor?} of the rules in mk/."""
    text = ""
    for path in sorted(glob.glob(os.path.join(root, "mk/*.mk"))):
        with open(path, encoding="utf-8") as f:
            text += re.sub(r"\\\n\s*", " ", f.read()) + "\n"
    values = dict(re.findall(r"^(\w+)[ \t]*[:?]?=[ \t]*(.*)$", text, re.M))
    found = {}
    for line in text.split("\n"):
        # A rule written in a `define` doubles its dollars, and names its program by argument.
        line = line.replace("$$", "$")
        if not line.startswith("\t") or not RUNS_SDK.search(line):
            continue
        for _ in range(4):
            line = re.sub(r"\$\((\w+_(?:CARGO|DIR))\)", lambda m: values.get(m[1], m[0]), line)
        m = MANIFEST.search(line)
        if m is None:
            continue
        where = os.path.join(root, re.sub(r"\$\(\d\)", "*", m[1]), "Cargo.toml")
        for manifest in glob.glob(where):
            found[os.path.relpath(os.path.dirname(manifest), root)] = "--vendored" in line
    return found


def with_std(root=ROOT):
    """The directories of ring-3 programs whose sources do not say `no_std`."""
    out = set()
    for base in ("userspace/*/*", "third_party/ports/*"):
        for manifest in glob.glob(os.path.join(root, base, "Cargo.toml")):
            d = os.path.dirname(manifest)
            roots = [p for n in ("src/main.rs", "src/lib.rs", "src/bin/*.rs") for p in glob.glob(os.path.join(d, n))]
            sources = ""
            for p in [manifest, *roots]:
                with open(p, encoding="utf-8") as f:
                    sources += f.read()
            program = any(not p.endswith("lib.rs") for p in roots) or "[[bin" in sources
            if program and "no_std" not in sources:
                out.add(os.path.relpath(d, root))
    return out


def command(directory, vendored, isa, kconfig, target_dir, sdk=None):
    return [sys.executable, os.path.join(ROOT, "tools/build/sdk_cargo.py"), "--isa", isa, "--kconfig", kconfig,
            *(["--sdk", sdk] if sdk else []), "--target-dir", target_dir, *(["--vendored"] if vendored else []),
            "--", "check", "--release", "--manifest-path", f"{directory}/Cargo.toml", "--keep-going", "--message-format", "short"]


def check(directory, vendored, isa, kconfig, target_dir, sdk=None, run=subprocess.run):
    """Is this program free of errors? Its diagnostics go to stdout."""
    r = run(command(directory, vendored, isa, kconfig, target_dir, sdk), cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    print(r.stdout, end="")
    if TWICE in r.stdout:
        print(f"error: {directory}: `core` came from two builds, so the program was not checked")
        return False
    if r.returncode and not re.search(r"(?m)^(\S+: )?error", r.stdout):
        print(f"error: {directory}: the check did not finish (exit {r.returncode})")
    return r.returncode == 0


def main(argv):
    if argv == ["--list"]:
        built, lost = programs(), sorted(with_std() - set(programs()))
        print("\n".join(f"{d}\t{'vendored' if v else 'plain'}" for d, v in sorted(built.items())))
        for d in lost:
            print(f"error: {d}: a program with std, and no rule in mk/ builds it with sdk_cargo.py", file=sys.stderr)
        return int(bool(lost) or not built)
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    for name in ("--isa", "--kconfig", "--target-dir"):
        ap.add_argument(name, required=True)
    ap.add_argument("--sdk", help="the SDK `make sdk` made; without it std is built first, in the target directory")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("directories", nargs="*")
    a = ap.parse_args(argv)
    built = programs()
    asked = sorted(built) if a.all else [os.path.normpath(d) for d in a.directories]
    if not asked:
        ap.error("no program named")
    unknown = [d for d in asked if d not in built]
    if unknown:
        print("std programs: no rule in mk/ builds " + " ".join(unknown), file=sys.stderr)
        return 3
    return int(not all([check(d, built[d], a.isa, a.kconfig, a.target_dir, a.sdk) for d in asked]))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
