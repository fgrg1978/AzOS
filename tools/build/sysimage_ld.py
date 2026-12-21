#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The linker of a ring-3 image under Kconfig SHARED_SYSIMAGE (rustc's
`-C linker`): runs rust-lld with rustc's arguments unchanged, and records the
link so tools/build/sysimage_link.py can link the image again as a client of
the sealed system image.

The record is `$AZOS_SYSIMG_RECORD/<target>/<binary>/`: `link.json` (the
arguments, with every object file rustc made for this link copied beside it,
since rustc deletes its temporary ones) and `out.sha256` (the digest of the
static ELF this link wrote, which is how the client is found again among the
build's ELFs), with a copy of that ELF (`static.elf`) and the archive members
the link took (`why.tsv`, lld's `--why-extract`). Without
AZOS_SYSIMG_RECORD nothing is recorded.

    AZOS_RUST_LLD   the rust-lld to run (else found next to `rustc --print sysroot`)
"""
import hashlib
import json
import os
import subprocess
import sys


def rust_lld():
    lld = os.environ.get("AZOS_RUST_LLD")
    if lld:
        return lld
    sysroot = subprocess.run(["rustc", "--print", "sysroot"], capture_output=True, text=True, check=True).stdout.strip()
    host = next(l.split(": ", 1)[1] for l in subprocess.run(["rustc", "-vV"], capture_output=True, text=True,
                                                             check=True).stdout.splitlines() if l.startswith("host: "))
    return os.path.join(sysroot, "lib", "rustlib", host, "bin", "rust-lld")


def record(args, root):
    out = args[args.index("-o") + 1]
    deps = os.path.dirname(out)
    target = os.path.basename(os.path.dirname(os.path.dirname(deps)))
    name = os.path.basename(out).rsplit("-", 1)[0]
    d = os.path.join(root, target, name)
    os.makedirs(d, exist_ok=True)
    # The system-image relink supplies its own layout and entry. Rustc removes
    # the target spec's materialized script after this invocation.
    kept = []
    script = next((i for i, (flag, path) in enumerate(zip(args, args[1:]))
                   if flag == "--script" and os.path.basename(path).startswith("rustc-") and path.endswith("-linkfile.ld")), len(args))
    for a in args[:script] + args[script + 2:]:
        if a.endswith(".o") and os.path.isfile(a):
            dst = os.path.join(d, hashlib.sha256(os.path.abspath(a).encode()).hexdigest()[:8] + "-" + os.path.basename(a))
            with open(a, "rb") as src, open(dst, "wb") as f:
                f.write(src.read())
            kept.append(dst)
        else:
            kept.append(a)
    with open(os.path.join(d, "link.json"), "w") as f:
        json.dump(kept, f, indent=0)
    with open(out, "rb") as f:
        elf = f.read()
    with open(os.path.join(d, "static.elf"), "wb") as f:
        f.write(elf)
    os.replace(out + ".why", os.path.join(d, "why.tsv"))
    with open(os.path.join(d, "out.sha256"), "w") as f:
        f.write(hashlib.sha256(elf).hexdigest() + "\n")


def main():
    args = sys.argv[1:]
    root = os.environ.get("AZOS_SYSIMG_RECORD")
    why = []
    if root and "-o" in args:
        why = ["--why-extract=" + args[args.index("-o") + 1] + ".why"]
    rc = subprocess.call([rust_lld()] + args + why)
    if rc == 0 and why:
        record(args, root)
    sys.exit(rc)


if __name__ == "__main__":
    main()
