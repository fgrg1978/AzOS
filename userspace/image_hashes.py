#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Write the SHA-256 of every ELF the disk image ships, keyed by its FAT32 name.

    python3 userspace/image_hashes.py $AZOS_OUT/build/image_hashes.rs HELLO.ELF=$AZOS_OUT/build/hello.elf ...

The Makefile passes only the images the .config enables (Kconfig USERSPACE_<NAME>);
no pair at all writes an empty table.

The output is Rust, `include!`d by `crates/core/caps/src/seccomp.rs`: the kernel binds
each seccomp image profile to the digest of the exact bytes the Makefile copies
onto the image, not to the file name those bytes are copied under.

The file is rewritten only when its contents change, so a `make` that rebuilt
nothing leaves its mtime alone and cargo does not recompile the kernel.
"""

import hashlib
import os
import re
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../tools/image"))
import sysimage_pack  # noqa: E402


def image_layout(name, image):
    """Resident address span (including BSS) and the main thread's stack request.

    A client of a system image has its copy of the image's data far above its own segments, and the kernel places the two
    apart: nothing is mapped between them, so the span puts that block right after the program's last page."""
    if image[:6] != b"\x7fELF\x02\x01" or len(image) < 64:
        raise ValueError(f"{name}: expected little-endian ELF64")
    off, = struct.unpack_from("<Q", image, 32)
    stride, count = struct.unpack_from("<HH", image, 54)
    if stride < 56 or off + stride * count > len(image):
        raise ValueError(f"{name}: incomplete program header table")
    loads = []
    stack = 0
    page = 1
    for i in range(count):
        kind, _, _, va, _, _, size, align = struct.unpack_from("<IIQQQQQQ", image, off + i * stride)
        if kind == 1 and size:
            if va + size >= 1 << 64:
                raise ValueError(f"{name}: overflowing PT_LOAD")
            loads.append((va, va + size))
            page = max(page, align)
        elif kind == 0x6474e551:
            stack = max(stack, size)
    if not loads:
        raise ValueError(f"{name}: no resident segments")
    lo, hi = min(lo for lo, _ in loads), max(hi for _, hi in loads)
    named = sysimage_pack.named_image(sysimage_pack.Elf(image))
    if named:
        _, base, length, _ = named
        own = max((end for at, end in loads if at < base), default=lo)
        hi = -(-own // page) * page + max(hi - (base + length), 0)
    return lo, hi, stack


def check(table_path, pairs):
    """Exit non-zero unless every NAME=path has the digest the table lists.

    For a gate scenario that deletes and rebuilds an ELF after the kernel was
    built: a rebuilt image whose bytes differ from the table would be refused at
    boot, which reads like a kernel fault. This says which image and why, before
    anything boots.
    """
    text = open(table_path, encoding="utf-8").read()
    table = {}
    for m in re.finditer(r'\("([A-Z0-9_]+\.ELF)", \[([^\]]*)\]\)', text):
        table[m.group(1)] = bytes(int(b, 16) for b in m.group(2).split(","))
    mismatches = 0
    for pair in pairs:
        name, sep, path = pair.partition("=")
        if not sep or not name or not path:
            sys.exit(f"image_hashes.py: expected NAME=path, got {pair!r}")
        with open(path, "rb") as f:
            digest = hashlib.sha256(f.read()).digest()
        if table.get(name) != digest:
            listed = table[name].hex()[:16] + "..." if name in table else "no entry"
            print(f"image_hashes.py: {name} ({path}) is sha256 {digest.hex()[:16]}..., "
                  f"{table_path} lists {listed}")
            mismatches += 1
    sys.exit(1 if mismatches else 0)


def main(argv):
    if len(argv) >= 2 and argv[1] == "--check":
        if len(argv) < 4:
            sys.exit("usage: image_hashes.py --check <table.rs> NAME=path.elf ...")
        if os.environ.get("CI_FAST") == "1":
            sys.exit(0)  # a fast repeat's kernel starts a program by its name (tools/gate/ci/fast.sh)
        check(argv[2], argv[3:])
    # `--const NAME` names the table (default IMAGE_SHA256) and
    # `--skip-missing` leaves out a NAME=path whose file was not built: the
    # third-party table (`$AZOS_OUT/build/thirdparty_hashes.rs`) lists a program only when
    # its own make target has built it, and is an empty table otherwise.
    const = "IMAGE_SHA256"
    skip_missing = False
    while len(argv) > 1 and argv[1].startswith("--"):
        if argv[1] == "--const" and len(argv) > 2:
            const = argv[2]
            argv = argv[:1] + argv[3:]
        elif argv[1] == "--skip-missing":
            skip_missing = True
            argv = argv[:1] + argv[2:]
        else:
            sys.exit(f"image_hashes.py: unknown option {argv[1]}")
    if len(argv) < 2:
        sys.exit("usage: image_hashes.py [--const NAME] [--skip-missing] <out.rs> [NAME=path.elf ...]")
    out = argv[1]
    paths = {}
    pairs = []
    for arg in argv[2:]:
        key, sep, value = arg.partition("=")
        if key == "--stdimage" and sep:
            if os.path.isfile(value):  # a selection with fewer than two programs on `std` has none
                paths[key] = value
        elif key in ("--sysimage", "--runtime") and sep:
            paths[key] = value
        else:
            pairs.append(arg)
    layouts = {}
    rows = []
    seen = set()
    for pair in pairs:
        name, sep, path = pair.partition("=")
        if not sep or not name or not path:
            sys.exit(f"image_hashes.py: expected NAME=path, got {pair!r}")
        if name in seen:
            sys.exit(f"image_hashes.py: {name} is listed twice")
        seen.add(name)
        if skip_missing and not os.path.isfile(path):
            continue
        try:
            with open(path, "rb") as f:
                image = f.read()
        except FileNotFoundError:
            sys.exit(f"image_hashes.py: missing {name} ({path})")
        digest = hashlib.sha256(image).digest()
        layouts[name] = (image_layout(name, image), len(image))
        rows.append((name, path, digest))

    lines = [
        "// Generated by userspace/image_hashes.py from the ELFs the Makefile copies",
        "// onto the disk image. Do not edit: `make $AZOS_OUT/build/image_hashes.rs` rewrites it.",
        "",
        "/// `(name on the FAT32 image, SHA-256 of the ELF copied under that name)`,",
        "/// in Makefile copy order.",
        f"pub const {const}: &[(&str, [u8; 32])] = &[",
    ]
    for name, path, digest in rows:
        lines.append(f"    // {path}")
        body = ", ".join(f"0x{b:02x}" for b in digest)
        lines.append(f'    ("{name}", [{body}]),')
    lines.append("];")
    # The sealed system images (Kconfig SHARED_SYSIMAGE, `--sysimage=` and
    # `--stdimage=`): a digest of theirs is never a program's, so each is a
    # constant of its own, which the kernel compares the file with at boot.
    # Every image table carries them. `SHARED_LAYOUT` spans both windows.
    lines.append("#[allow(dead_code)]")
    lines.append("pub const fn image_layout(name: &[u8]) -> Option<((u64, u64, u64), u64)> {")
    lines.append("    match name {")
    for name, layout in layouts.items():
        lines.append(f'        b"{name}" => Some({layout}),')
    lines.extend(["        _ => None,", "    }", "}"])
    if const == "IMAGE_SHA256":
        for keys, symbol in [(("--runtime",), "RUNTIME_LAYOUT"), (("--sysimage", "--stdimage"), "SHARED_LAYOUT")]:
            spans = []
            for key in keys:
                if key in paths:
                    with open(paths[key], "rb") as f:
                        spans.append(image_layout(paths[key], f.read()))
            value = f"Some({(min(s[0] for s in spans), max(s[1] for s in spans), max(s[2] for s in spans))})" if spans else "None"
            lines.append("#[allow(dead_code)]")
            lines.append(f"pub const {symbol}: Option<(u64, u64, u64)> = {value};")
        layout = layouts["COMPMGR.ELF"][0] if "COMPMGR.ELF" in layouts else None
        value = f"Some({layout})" if layout is not None else "None"
        lines.append(f"pub const COMPMGR_LAYOUT: Option<(u64, u64, u64)> = {value};")
        for key, symbol, file in [("--sysimage", "SYSIMAGE_SHA256", "SYSIMG.ELF"), ("--stdimage", "STDIMAGE_SHA256", "STDIMG.ELF")]:
            value = "None"
            if key in paths:
                with open(paths[key], "rb") as f:
                    value = f"Some([{', '.join(f'0x{b:02x}' for b in hashlib.sha256(f.read()).digest())}])"
            lines.append(f"/// SHA-256 of {file}, a sealed system image; `None` without one.")
            lines.append("#[allow(dead_code)] // read only by a `sysimage` kernel")
            lines.append(f"pub const {symbol}: Option<[u8; 32]> = {value};")
    text = "\n".join(lines) + "\n"

    try:
        with open(out, "r", encoding="utf-8") as f:
            if f.read() == text:
                return
    except FileNotFoundError:
        pass
    os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
    tmp = out + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, out)


if __name__ == "__main__":
    main(sys.argv)
