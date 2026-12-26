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

No table is written when a program could not be told where its vDSO is (`vdso_findings`): the kernel would refuse it at its start.
"""

import ast
import hashlib
import os
import re
import struct
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path[:0] = [os.path.join(ROOT, "tools/image"), os.path.join(ROOT, "tools/lint")]
import elf_page_perms  # noqa: E402
import sysimage_pack  # noqa: E402

VDSO_RS = os.path.join(ROOT, "crates/core/abi/src/vdso.rs")


def vdso_word():
    """`(mark, place of the word behind the mark's start, alignment)`: `BASE_MARK`, `BASE_AT` and `BASE_STEP` of azos_abi."""
    with open(VDSO_RS, encoding="utf-8") as f:
        text = f.read()
    mark = re.search(r'^pub const BASE_MARK: .* = \*(b"[^"]*");', text, re.M)
    at, step = (int(re.search(rf"^pub const {name}: usize = (\d+);", text, re.M).group(1)) for name in ("BASE_AT", "BASE_STEP"))
    return ast.literal_eval(mark.group(1)), at, step


def vdso_findings(image, shared=False):
    """Why the kernel could not write the vDSO's address into this program, as lines, each with its likely cause. A program has a
    marked word for each copy of azos_abi in it, and the kernel writes those in the pages it then seals (`uaccess::hand_vdso_base`).
    `shared`: the file is a system image, whose word is in the pages each of its programs brings."""
    mark, word_at, step = vdso_word()
    elf = sysimage_pack.Elf(image)
    words = [p[3] + m.start() for p in elf.ph if p[0] == sysimage_pack.PT_LOAD
             for m in re.finditer(re.escape(mark), elf.d[p[2]:p[2] + p[5]])]
    if shared:
        return [f"the shared image holds a vDSO word at {at:#x}, which no launch writes: tools/build/sysimage_link.py left it out of the "
                "pages of the calls" for at in words]
    if not elf_page_perms.is_native(image):
        others = [f"an AzOS note of type {ty:#x}" for ty in sorted(elf_page_perms.azos_notes(image))]
        return [f"it has {what} and no AzOS ABI note, so the kernel would not run it as a native program: the link dropped "
                ".note.azos.abi, or it was built before ABI 1.0"
                for what in others + [f"a vDSO word at {at:#x}" for at in words]]
    if not words:
        return ["it has no word for the address of its vDSO: it was built with an azos_abi older than ABI 1.6, or the link dropped "
                ".data.rel.ro.azos_vdso. Build it again"]
    inside = lambda at, kind: any(p[0] == kind and p[3] <= at and at + word_at + 8 <= p[3] + p[6] for p in elf.ph)
    called = [at for at in words if inside(at, sysimage_pack.PT_SYSIMAGE_CALLS)]
    out = [f"its vDSO word at {at:#x} is not at a multiple of {step}: a linker script gave .data.rel.ro.azos_vdso another alignment"
           for at in words if at % step]
    out += [f"its vDSO word at {at:#x} is not wholly inside PT_GNU_RELRO: it was linked without `-z relro`, or a linker script put "
            ".data.rel.ro.azos_vdso elsewhere" for at in words if at not in called and not inside(at, elf_page_perms.PT_GNU_RELRO)]
    if sysimage_pack.names_image(elf) and not called:
        out.append("it runs on a shared system image and has no vDSO word in PT_SYSIMAGE_CALLS: tools/build/sysimage_link.py did not "
                   "place the image's word")
    return out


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
    unfit = []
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
        unfit += [f"image_hashes.py: {name} ({path}): {why}" for why in vdso_findings(image)]
        rows.append((name, path, digest))
    for key in ("--sysimage", "--stdimage"):
        if key in paths:
            with open(paths[key], "rb") as f:
                unfit += [f"image_hashes.py: {paths[key]}: {why}" for why in vdso_findings(f.read(), shared=True)]
    if unfit:
        sys.exit("\n".join(unfit))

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
