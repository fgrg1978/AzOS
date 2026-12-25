#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Link an image outside rustc with the ISA's target spec.

    user_link_args.py <isa> -- rust-lld -flavor gnu ...

It reads the same flags and materializes the same entry script as a Rust link.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = os.path.realpath(azos_tools.ROOT)
SPECS = {"riscv64": "riscv64imac-unknown-azos", "aarch64": "aarch64-unknown-azos", "x86_64": "x86_64-unknown-azos"}


def link_args(spec):
    args = list(spec.get("pre-link-args", {}).get(spec["linker-flavor"], []))
    # What rustc adds for these spec fields (a static-pie executable, no RELRO).
    if spec.get("static-position-independent-executables") and spec.get("crt-static-default"):
        args += ["-static", "-pie", "--no-dynamic-linker", "-z", "text"]
    if spec.get("relro-level") == "off":
        args += ["-z", "norelro"]
    elif spec.get("relro-level") == "full":
        args += ["-z", "relro", "-z", "now"]
    if spec.get("eh-frame-header") is False:
        args += ["--no-eh-frame-hdr"]
    return args


def main():
    argv = sys.argv[1:]
    if len(argv) < 3 or argv[0] not in SPECS or argv[1] != "--":
        sys.exit("usage: user_link_args.py <riscv64|aarch64|x86_64> -- LINKER ...")
    isa, _, linker, *rest = argv
    with open(os.path.join(ROOT, "sdk", "targets", SPECS[isa] + ".json")) as f:
        spec = json.load(f)
    args = link_args(spec)
    with tempfile.TemporaryDirectory(prefix="azos-user-link-") as tmp:
        script = Path(tmp, "user.ld")
        script.write_text(spec["link-script"], encoding="utf-8")
        return subprocess.call([linker, *rest, *args, "-T", str(script)])


if __name__ == "__main__":
    sys.exit(main())
