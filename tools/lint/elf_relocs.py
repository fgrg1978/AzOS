#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Every built user image may be relocated.

The image contract (crates/core/image/src/lib.rs): a native image is a static
PIE (`ET_DYN`, no `PT_INTERP`) whose only dynamic relocations are its machine's
`R_*_RELATIVE`, each against a word of a writable segment, so the loader may
place it at another base. The loader refuses a native image that breaks it
(`elf_bounds::check_native_layout`, `check_relocs`, Kconfig
ELF_REFUSE_NON_RELATIVE); this lint names it at build time, for every image it
is given, the ones without the ABI note included. The Linux images (lxhello,
the Linux runtime) and the relibc C programs (zig links them ET_EXEC) are not
given to it.

  elf_relocs.py [--dump] ELF...  exit 1 and name each finding; --dump prints
                                 each image's relocation types
  elf_relocs.py --self-test      each check finds its crafted image
"""
import struct
import sys

EM_RISCV, EM_AARCH64, EM_X86_64 = 0xF3, 0xB7, 0x3E
RELATIVE = {EM_RISCV: 3, EM_AARCH64: 1027, EM_X86_64: 8}
NAMES = {EM_RISCV: "R_RISCV", EM_AARCH64: "R_AARCH64", EM_X86_64: "R_X86_64"}
ET_DYN, PT_LOAD, PT_DYNAMIC, PT_INTERP = 3, 1, 2, 3
DT_RELA, DT_RELASZ, DT_RELAENT, DT_FLAGS, DF_TEXTREL = 7, 8, 9, 30, 4
# DT_NEEDED, DT_PLTRELSZ, DT_REL, DT_RELSZ, DT_TEXTREL, DT_JMPREL, DT_RELRSZ, DT_RELR.
OTHER_FORMS = {1: "DT_NEEDED", 2: "DT_PLTRELSZ", 17: "DT_REL", 18: "DT_RELSZ", 22: "DT_TEXTREL",
               23: "DT_JMPREL", 35: "DT_RELRSZ", 36: "DT_RELR"}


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


def scan(data):
    """(findings, {type: count}, machine) of one image; None when not a 64-bit LE ELF."""
    h = headers(data)
    if h is None:
        return None
    e_type, machine, phs = h
    out, types = [], {}
    if e_type != ET_DYN:
        out.append(f"e_type {e_type}, not ET_DYN: linked for one address")
    if any(p[0] == PT_INTERP for p in phs):
        out.append("PT_INTERP: asks for a dynamic linker")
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
    size = tags.get(DT_RELASZ, 0)
    if not size:
        return out, types, machine
    table = at_va(data, phs, tags.get(DT_RELA, 0), size)
    if table is None or tags.get(DT_RELAENT, 24) != 24 or size % 24:
        out.append("the relocation table does not read")
        return out, types, machine
    writable = [(va, va + ms) for t, f, _o, va, _fs, ms in phs if t == PT_LOAD and f & 2]
    outside = []
    for k in range(size // 24):
        r_offset, r_info, _add = struct.unpack_from("<QQq", table, 24 * k)
        types[r_info & 0xFFFFFFFF] = types.get(r_info & 0xFFFFFFFF, 0) + 1
        if not any(lo <= r_offset and r_offset + 8 <= hi for lo, hi in writable):
            outside.append(r_offset)
    rel = RELATIVE.get(machine)
    for ty, n in sorted(types.items()):
        if ty != rel:
            out.append(f"{n} relocation(s) of type {ty}, not {NAMES.get(machine, '?')}_RELATIVE")
    if outside:
        out.append(f"{len(outside)} relocation(s) outside a writable segment, first at {outside[0]:#x}")
    return out, types, machine


def dump_line(types, machine):
    rel = RELATIVE.get(machine)
    if not types:
        return "no dynamic relocations"
    return ", ".join(f"{n} {NAMES.get(machine, '?') + '_RELATIVE' if ty == rel else f'type {ty}'}"
                     for ty, n in sorted(types.items()))


def crafted(machine, relocs, e_type=ET_DYN, tags=(), interp=False):
    """A static PIE: rela in an R segment at 0x200000, text RX at 0x201000,
    data RW at 0x202000 with the dynamic table at its start; `relocs`:
    [(r_offset, type)], `tags`: extra (tag, value) dynamic entries."""
    phs = [(PT_LOAD, 4, 0x1000, 0x200000, 0x400, 0x400), (PT_LOAD, 5, 0x2000, 0x201000, 0x100, 0x100),
           (PT_LOAD, 6, 0x3000, 0x202000, 0x200, 0x200), (PT_DYNAMIC, 6, 0x3000, 0x202000, 0x100, 0x100)]
    if interp:
        phs.append((PT_INTERP, 4, 0x3900, 0, 8, 8))
    img = bytearray(0x4000)
    img[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<HHIQQ", img, 16, e_type, machine, 1, 0x201000, 64)
    struct.pack_into("<HH", img, 54, 56, len(phs))
    for i, (t, f, off, va, fs, ms) in enumerate(phs):
        struct.pack_into("<IIQQQQQQ", img, 64 + 56 * i, t, f, off, va, va, fs, ms, 0x1000)
    for i, (off, ty) in enumerate(relocs):
        struct.pack_into("<QQq", img, 0x1000 + 24 * i, off, ty, 0x201010)
    dyn = [(DT_RELA, 0x200000), (DT_RELASZ, 24 * len(relocs)), (DT_RELAENT, 24)] + list(tags)
    for i, (tag, val) in enumerate(dyn):
        struct.pack_into("<QQ", img, 0x3000 + 16 * i, tag, val)
    return bytes(img)


def self_test():
    word = 0x202100
    for m, rel in RELATIVE.items():
        absolute = {EM_RISCV: 2, EM_AARCH64: 257, EM_X86_64: 1}[m]
        found, types, _ = scan(crafted(m, [(word, rel), (word + 8, rel)]))
        if found or types != {rel: 2}:
            print(f"self-test: machine {m:#x}, a relative-only image read {found} {types}")
            return 1
        cases = [
            (crafted(m, [(word, rel), (word + 8, absolute)]), f"of type {absolute}"),
            (crafted(m, [(0x201010, rel)]), "outside a writable segment"),
            (crafted(m, [], e_type=2), "not ET_DYN"),
            (crafted(m, [], interp=True), "PT_INTERP"),
            (crafted(m, [], tags=[(23, 0x200000)]), "DT_JMPREL"),
            (crafted(m, [], tags=[(36, 0x200000)]), "DT_RELR"),
            (crafted(m, [], tags=[(DT_FLAGS, DF_TEXTREL)]), "DF_TEXTREL"),
        ]
        for img, want in cases:
            found = scan(img)[0]
            if not any(want in f for f in found):
                print(f"self-test: machine {m:#x}, the image with {want!r} read {found}")
                return 1
    return 0


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    dump = argv[:1] == ["--dump"]
    argv = argv[1:] if dump else argv
    if not argv:
        print("no ELF named")
        return 1
    bad = 0
    for path in argv:
        with open(path, "rb") as f:
            res = scan(f.read())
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
