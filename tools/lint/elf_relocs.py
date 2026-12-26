#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Every built user image keeps the image contract.

The image contract (crates/core/image/src/lib.rs): a native image is `ET_DYN`
(relocatable: its only dynamic relocations are its machine's `R_*_RELATIVE`,
each against a word of a writable segment) or `ET_EXEC` (fixed address, never
relocated), and neither has `PT_INTERP`. The loader refuses a native image
that breaks it (`elf_bounds::check_native_layout`, `check_relocs`); this lint
names it at build time, for every image it is given, the ones without the ABI
note included. `--pie` also refuses a fixed-address image: the programs of
the build are system programs, which a system image needs relocatable. The
Linux images (lxhello, the Linux runtime) are not given to it.

The loader judges a large image by the start of its file (`elf_bounds::head_len`).
The headers and the notes of every image must end in the first `HEAD_BYTES`,
which it reads whatever the configuration.

  elf_relocs.py [--pie] [--dump] ELF...  exit 1 and name each finding; --dump
                                         prints each image's relocation types
  elf_relocs.py --self-test              each check finds its crafted image
"""
import os
import re
import struct
import sys

HEAD_RS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../crates/core/image/src/image_head.rs")
EM_RISCV, EM_AARCH64, EM_X86_64 = 0xF3, 0xB7, 0x3E
RELATIVE = {EM_RISCV: 3, EM_AARCH64: 1027, EM_X86_64: 8}
NAMES = {EM_RISCV: "R_RISCV", EM_AARCH64: "R_AARCH64", EM_X86_64: "R_X86_64"}
ET_EXEC, ET_DYN, PT_LOAD, PT_DYNAMIC, PT_INTERP, PT_NOTE, PT_GNU_PROPERTY = 2, 3, 1, 2, 3, 4, 0x6474E553
DT_RELA, DT_RELASZ, DT_RELAENT, DT_FLAGS, DF_TEXTREL = 7, 8, 9, 30, 4
DT_RELRSZ, DT_RELR, DT_RELRENT = 35, 36, 37
# Key of the `DT_RELR` entries in the counts `scan` returns: they all are relative.
RELR = -1
# DT_NEEDED, DT_PLTRELSZ, DT_REL, DT_RELSZ, DT_TEXTREL, DT_JMPREL.
OTHER_FORMS = {1: "DT_NEEDED", 2: "DT_PLTRELSZ", 17: "DT_REL", 18: "DT_RELSZ", 22: "DT_TEXTREL",
               23: "DT_JMPREL"}


def head_bytes():
    """`elf_bounds::HEAD_BYTES`."""
    with open(HEAD_RS, encoding="utf-8") as f:
        return int(re.search(r"^pub const HEAD_BYTES: usize = (\d+);", f.read(), re.M).group(1))


def late_heads(data, phs, limit):
    """What the loader reads before it judges an image and that ends past the first `limit` bytes of the file."""
    phoff, = struct.unpack_from("<Q", data, 32)
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    ends = [("the program headers", phoff + phentsize * phnum)]
    ends += [("a note", off + fs) for t, _f, off, _va, fs, _ms in phs if t in (PT_NOTE, PT_GNU_PROPERTY)]
    return [f"{what} ends at byte {end:#x} of the file: the loader judges the image by the first {limit:#x}"
            for what, end in ends if end > min(limit, len(data))]


def headers(data):
    """(e_type, e_machine, [(p_type, p_flags, p_offset, p_vaddr, p_filesz,
    p_memsz)]); None when `data` is not a 64-bit little-endian ELF."""
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return None
    e_type, machine = struct.unpack_from("<HH", data, 16)
    phoff, = struct.unpack_from("<Q", data, 32)
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    phs = []
    for i in range(phnum):
        t, f, off, va, _pa, fs, ms, _al = struct.unpack_from("<IIQQQQQQ", data, phoff + i * phentsize)
        phs.append((t, f, off, va, fs, ms))
    return e_type, machine, phs


def at_va(data, phs, va, n):
    """The `n` file bytes at `va`, from the PT_LOAD that holds them; None if none."""
    for t, _f, off, sva, fs, _ms in phs:
        if t == PT_LOAD and sva <= va and va + n <= sva + fs:
            return data[off + va - sva:off + va - sva + n]
    return None


def scan(data, pie=False):
    """(findings, {type: count}, machine) of one image; None when not a 64-bit
    LE ELF. `pie`: a fixed-address image is a finding too."""
    h = headers(data)
    if h is None:
        return None
    e_type, machine, phs = h
    out, types = late_heads(data, phs, head_bytes()), {}
    if e_type not in (ET_DYN, ET_EXEC):
        out.append(f"e_type {e_type}: not an executable")
    elif e_type == ET_EXEC and pie:
        out.append("e_type ET_EXEC: linked for one address, not relocatable")
    if any(p[0] == PT_INTERP for p in phs):
        out.append("PT_INTERP: asks for a dynamic linker")
    if e_type != ET_DYN:
        return out, types, machine
    dyn = [p for p in phs if p[0] == PT_DYNAMIC]
    if not dyn:
        return out, types, machine
    tags = {}
    _t, _f, _off, dva, _fs, dms = dyn[0]
    for k in range(dms // 16):
        e = at_va(data, phs, dva + 16 * k, 16)
        if e is None:
            out.append("the dynamic table does not read")
            return out, types, machine
        tag, val = struct.unpack("<QQ", e)
        if tag == 0:
            break
        tags[tag] = val
    out += [f"{name}: not a relative relocation" for tag, name in OTHER_FORMS.items() if tag in tags]
    if tags.get(DT_FLAGS, 0) & DF_TEXTREL:
        out.append("DF_TEXTREL: text relocations")
    writable = [(va, va + ms) for t, f, _o, va, _fs, ms in phs if t == PT_LOAD and f & 2]
    outside = []
    size = tags.get(DT_RELASZ, 0)
    if size:
        table = at_va(data, phs, tags.get(DT_RELA, 0), size)
        if table is None or tags.get(DT_RELAENT, 24) != 24 or size % 24:
            out.append("the relocation table does not read")
            return out, types, machine
        for k in range(size // 24):
            r_offset, r_info, _add = struct.unpack_from("<QQq", table, 24 * k)
            types[r_info & 0xFFFFFFFF] = types.get(r_info & 0xFFFFFFFF, 0) + 1
            if not any(lo <= r_offset and r_offset + 8 <= hi for lo, hi in writable):
                outside.append(r_offset)
    relr_size = tags.get(DT_RELRSZ, 0)
    if relr_size:
        words = at_va(data, phs, tags.get(DT_RELR, 0), relr_size)
        if words is None or tags.get(DT_RELRENT, 8) != 8 or relr_size % 8:
            out.append("the relocation table does not read")
            return out, types, machine
        following = 0
        for (entry,) in struct.iter_unpack("<Q", words):
            if entry & 1:
                targets = [following + 8 * (bit - 1) for bit in range(1, 64) if entry >> bit & 1]
                following += 63 * 8
            else:
                targets = [entry]
                following = entry + 8
            types[RELR] = types.get(RELR, 0) + len(targets)
            outside += [t for t in targets if not any(lo <= t and t + 8 <= hi for lo, hi in writable)]
    rel = RELATIVE.get(machine)
    for ty, n in sorted(types.items()):
        if ty not in (rel, RELR):
            out.append(f"{n} relocation(s) of type {ty}, not {NAMES.get(machine, '?')}_RELATIVE")
    if outside:
        out.append(f"{len(outside)} relocation(s) outside a writable segment, first at {outside[0]:#x}")
    return out, types, machine


def dump_line(types, machine):
    rel = RELATIVE.get(machine)
    if not types:
        return "no dynamic relocations"
    return ", ".join(f"{n} RELR" if ty == RELR else f"{n} {NAMES.get(machine, '?') + '_RELATIVE' if ty == rel else f'type {ty}'}"
                     for ty, n in sorted(types.items()))


def crafted(machine, relocs, e_type=ET_DYN, tags=(), interp=False, relr=(), note=None):
    """A static PIE: rela in an R segment at 0x200000, text RX at 0x201000,
    data RW at 0x202000 with the dynamic table at its start; `relocs`:
    [(r_offset, type)], `tags`: extra (tag, value) dynamic entries, `relr`: the
    words of a `DT_RELR` table at 0x200200, `note`: (type, offset, length) of a note's header."""
    phs = [(PT_LOAD, 4, 0x1000, 0x200000, 0x400, 0x400), (PT_LOAD, 5, 0x2000, 0x201000, 0x100, 0x100),
           (PT_LOAD, 6, 0x3000, 0x202000, 0x200, 0x200), (PT_DYNAMIC, 6, 0x3000, 0x202000, 0x100, 0x100)]
    if interp:
        phs.append((PT_INTERP, 4, 0x3900, 0, 8, 8))
    if note:
        phs.append((note[0], 4, note[1], 0, note[2], note[2]))
    img = bytearray(0x4000)
    img[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<HHIQQ", img, 16, e_type, machine, 1, 0x201000, 64)
    struct.pack_into("<HH", img, 54, 56, len(phs))
    for i, (t, f, off, va, fs, ms) in enumerate(phs):
        struct.pack_into("<IIQQQQQQ", img, 64 + 56 * i, t, f, off, va, va, fs, ms, 0x1000)
    for i, (off, ty) in enumerate(relocs):
        struct.pack_into("<QQq", img, 0x1000 + 24 * i, off, ty, 0x201010)
    for i, w in enumerate(relr):
        struct.pack_into("<Q", img, 0x1200 + 8 * i, w)
    dyn = [(DT_RELA, 0x200000), (DT_RELASZ, 24 * len(relocs)), (DT_RELAENT, 24)]
    if relr:
        dyn += [(DT_RELR, 0x200200), (DT_RELRSZ, 8 * len(relr)), (DT_RELRENT, 8)]
    dyn += list(tags)
    for i, (tag, val) in enumerate(dyn):
        struct.pack_into("<QQ", img, 0x3000 + 16 * i, tag, val)
    return bytes(img)


def self_test():
    word, limit = 0x202100, head_bytes()
    for m, rel in RELATIVE.items():
        absolute = {EM_RISCV: 2, EM_AARCH64: 257, EM_X86_64: 1}[m]
        found, types, _ = scan(crafted(m, [(word, rel), (word + 8, rel)]))
        if found or types != {rel: 2}:
            print(f"self-test: machine {m:#x}, a relative-only image read {found} {types}")
            return 1
        cases = [
            (crafted(m, [(word, rel), (word + 8, absolute)]), f"of type {absolute}"),
            (crafted(m, [(0x201010, rel)]), "outside a writable segment"),
            (crafted(m, [], e_type=1), "not an executable"),
            (crafted(m, [], interp=True), "PT_INTERP"),
            (crafted(m, [], tags=[(23, 0x200000)]), "DT_JMPREL"),
            (crafted(m, [], relr=[0x201008]), "outside a writable segment"),
            (crafted(m, [], relr=[word, 1 | 1 << 1 | 1 << 62]), "outside a writable segment"),
            (crafted(m, [], relr=[word], tags=[(DT_RELRENT, 16)]), "does not read"),
            (crafted(m, [], tags=[(DT_FLAGS, DF_TEXTREL)]), "DF_TEXTREL"),
            (crafted(m, [], note=(PT_NOTE, limit - 0x1f, 0x20)), "a note ends at"),
            (crafted(m, [], note=(PT_GNU_PROPERTY, limit, 0x20)), "a note ends at"),
            (crafted(m, [], note=(PT_NOTE, 0x7fff_ffff_ffff_0000, 0x20)), "a note ends at"),
        ]
        for img, want in cases:
            found = scan(img)[0]
            if not any(want in f for f in found):
                print(f"self-test: machine {m:#x}, the image with {want!r} read {found}")
                return 1
        if scan(crafted(m, [], note=(PT_NOTE, limit - 0x20, 0x20)))[0]:
            print(f"self-test: machine {m:#x}, a note that ends with the first {limit:#x} bytes was refused")
            return 1
        found, types, _ = scan(crafted(m, [(word, rel)], relr=[word + 0x10, 1 | 1 << 1 | 1 << 3]))
        if found or types != {rel: 1, RELR: 3}:
            print(f"self-test: machine {m:#x}, an image with a RELR table read {found} {types}")
            return 1
        # A fixed-address image is never relocated: its relocations are not
        # held to the rule, and only --pie refuses it.
        fixed = crafted(m, [(word, absolute)], e_type=ET_EXEC)
        if scan(fixed)[0] or not any("not relocatable" in f for f in scan(fixed, pie=True)[0]):
            print(f"self-test: machine {m:#x}, a fixed-address image read {scan(fixed)[0]} / {scan(fixed, pie=True)[0]}")
            return 1
    return 0


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    pie = "--pie" in argv[:2]
    dump = "--dump" in argv[:2]
    argv = [a for a in argv[:2] if a not in ("--pie", "--dump")] + argv[2:]
    if not argv:
        print("no ELF named")
        return 1
    bad = 0
    for path in argv:
        with open(path, "rb") as f:
            res = scan(f.read(), pie)
        if res is None:
            bad += 1
            print(f"{path}: not a 64-bit little-endian ELF")
            continue
        found, types, machine = res
        if dump:
            print(f"{path}: {dump_line(types, machine)}")
        if found:
            bad += 1
            for line in found[:4]:
                print(f"{path}: {line}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
