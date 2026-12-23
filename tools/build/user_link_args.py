#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Link an image outside rustc with the ISA's target spec.

    user_link_args.py <isa> -- rust-lld -flavor gnu ...
    user_link_args.py --driver <isa> -- zig cc ...

Both read the same flags and materialize the same entry script as a Rust link.

zig's driver refuses `-pie`, `--apply-dynamic-relocs`, `-z text` and
`--fix-cortex-a53-843419`, so `--driver` gives the layout of a static
executable (ET_EXEC): the same image base, page size, entry, no RELRO and no
`.eh_frame_hdr`, with nothing to relocate.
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


# What a compiler driver gets (see the module doc): the layout of a static,
# not position-independent executable.
DRIVER_DROP = {"--apply-dynamic-relocs", "--pack-dyn-relocs=relr", "--fix-cortex-a53-843419", "-static", "-pie", "--no-dynamic-linker"}


def driver_args(args):
    """`args` as `-Wl,` flags a driver accepts: two-word options (`-e NAME`,
    `-z KEY`) as one flag, `-zKEY` as `-z,KEY`, the PIE-only ones dropped."""
    out, i = [], 0
    while i < len(args):
        a = args[i]
        if a in ("-e", "-z") and i + 1 < len(args):
            if not (a == "-z" and args[i + 1] == "text"):
                out.append(f"-Wl,{a},{args[i + 1]}")
            i += 2
            continue
        if a.startswith("-z") and len(a) > 2:
            out.append(f"-Wl,-z,{a[2:]}")
        elif a not in DRIVER_DROP:
            out.append("-Wl," + a)
        i += 1
    return out


def main():
    argv = sys.argv[1:]
    driver = argv[:1] == ["--driver"]
    if driver:
        argv = argv[1:]
    if len(argv) < 3 or argv[0] not in SPECS or argv[1] != "--":
        sys.exit("usage: user_link_args.py [--driver] <riscv64|aarch64|x86_64> -- LINKER ...")
    isa, _, linker, *rest = argv
    with open(os.path.join(ROOT, "sdk", "targets", SPECS[isa] + ".json")) as f:
        spec = json.load(f)
    args = link_args(spec)
    if driver and not rest:
        sys.exit("user_link_args.py: expected a compiler-driver subcommand")
    with tempfile.TemporaryDirectory(prefix="azos-user-link-") as tmp:
        script = Path(tmp, "user.ld")
        script.write_text(spec["link-script"], encoding="utf-8")
        if driver:
            subcommand, *options = rest
            # Clear Zig's implicit --entry=_start so LLD uses ENTRY from the script.
            return subprocess.call([linker, subcommand, *driver_args(args), "-Wl,--entry=",
                                    "-T", str(script), *options])
        return subprocess.call([linker, *rest, *args, "-T", str(script)])


if __name__ == "__main__":
    sys.exit(main())
