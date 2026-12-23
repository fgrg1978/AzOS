#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""spdx_headers.py on a made-up git tree with one vendored crate: a stale
third-party block fails --check and a rewrite fixes it, a licence with no text
in LICENSES/ fails, --notices names the crate with its copyright line and not one
that only Linux links, and --image-notices drops what the volume does not carry.
Prints one line a case; exits 1 when a case goes the wrong way."""
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import image_crates  # noqa: E402

TOOL = os.path.join(HERE, "spdx_headers.py")
BEGIN = "# BEGIN third-party packages (tools/lint/spdx_headers.py writes this block)\n"
END = "# END third-party packages\n"
CARGO = '[package]\nname = "demo"\nversion = "1.2.3"\nauthors = ["A B <a@b.c>"]\nlicense = "MIT/Apache-2.0"\n'

PROGRAM = """[package]
name = "sh"
version = "0.1.0"
[dependencies]
demo = "1"
[target.'cfg(target_os = "linux")'.dependencies]
raw-linux = "1"
"""
LOCK = """[[package]]
name = "sh"
version = "0.1.0"
dependencies = ["demo", "raw-linux"]
[[package]]
name = "demo"
version = "1.2.3"
[[package]]
name = "raw-linux"
version = "1.2.3"
"""
NOTICE = """Demo

Parts
-----
- shell lib, MIT.
  Images: SH.ELF.
- musl, MIT.
  Images: LXTHR.ELF, *.KO.
- everywhere, MIT.

Tools
-----
- builder, ISC.
  Images: none.

Tail
----
text
"""


def put(root, rel, text):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


def run(root, *args):
    return subprocess.run([sys.executable, "-I", TOOL, "--root", root, *args], capture_output=True, text=True)


def main():
    results = [("image_crates.py's own cases", image_crates.self_test() == 0)]
    with tempfile.TemporaryDirectory() as root:
        put(root, "REUSE.toml", f"version = 1\n{BEGIN}{END}")
        put(root, "third_party/vendor/demo/Cargo.toml", CARGO)
        put(root, "third_party/vendor/raw-linux/Cargo.toml", CARGO.replace("demo", "raw-linux"))
        put(root, "kernel/Cargo.toml", '[package]\nname = "k"\nversion = "0.1.0"\n')
        put(root, "Cargo.lock", '[[package]]\nname = "k"\nversion = "0.1.0"\n')
        put(root, "userspace/services/sh/Cargo.toml", PROGRAM)
        put(root, "userspace/services/sh/Cargo.lock", LOCK)
        put(root, "userspace/services/sh/src/main.rs", "#![no_std]\n")
        put(root, "NOTICE", NOTICE)
        put(root, "third_party/vendor/demo/LICENSE-MIT", "Copyright (c) 2020 A B\n")
        for lic in ("MIT", "Apache-2.0"):
            put(root, f"LICENSES/{lic}.txt", lic + "\n")
        subprocess.run(["git", "-C", root, "init", "-q"], check=True)
        subprocess.run(["git", "-C", root, "add", "-A"], check=True)

        results.append(("stale block fails --check", run(root, "--check").returncode == 1))
        results.append(("rewrite succeeds", run(root).returncode == 0))
        text = open(os.path.join(root, "REUSE.toml")).read()
        results.append(("block names the package licence", 'path = "third_party/vendor/demo/**"' in text and '"MIT OR Apache-2.0"' in text))
        results.append(("fresh block passes --check", run(root, "--check").returncode == 0))

        out = os.path.join(root, "notices.txt")
        run(root, "--notices", out)
        notice = open(out).read()
        results.append(("notices carry name and copyright", "demo 1.2.3" in notice and "Copyright (c) 2020 A B" in notice))

        results.append(("a crate only Linux links has no notice", "raw-linux" not in notice))

        def volume(*images):
            r = run(root, "--image-notices", out + ".n", out + ".c", *images)
            return [open(out + x).read() if r.returncode == 0 else r.stderr for x in (".n", ".c")]
        text, crates = volume("SH.ELF")
        results.append(("a volume lists the crates of its programs", "demo 1.2.3" in crates))
        results.append(("a volume lists the components of its files",
                        "- shell lib" in text and "- everywhere" in text and "Tail" in text))
        results.append(("a volume leaves out the others", "- musl" not in text and "Tools" not in text))
        text, crates = volume()
        results.append(("the kernel alone carries no program's crate", "demo" not in crates and "- shell lib" not in text))

        os.remove(os.path.join(root, "LICENSES", "MIT.txt"))
        results.append(("licence without a text fails --check", run(root, "--check").returncode == 1))

    bad = 0
    for name, ok in results:
        print(f"{'ok  ' if ok else 'FAIL'} {name}")
        bad += not ok
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
