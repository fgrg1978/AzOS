#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Turn a static-pie ELF into a PE32+ UEFI application, for an ISA with no UEFI target.

  elf_to_pe.py <app.elf> <app.efi>

Each PT_LOAD becomes a section with its own permissions, so firmware that enforces them can; a segment both writable
and executable is refused. R_RISCV_RELATIVE relocations become base relocations; any other kind is refused.
"""
import struct
import sys
from pathlib import Path

EHDR = struct.Struct("<16sHHIQQQIHHHHHH")
PHDR = struct.Struct("<IIQQQQQQ")
SHDR = struct.Struct("<IIQQQQIIQQ")
RELA = struct.Struct("<QQq")
PT_LOAD, SHT_RELA, SHF_ALLOC = 1, 4, 2
PF_X, PF_W, PF_R = 1, 2, 4
R_RISCV_RELATIVE = 3
MACHINES = {243: 0x5064}  # EM_RISCV: IMAGE_FILE_MACHINE_RISCV64

PAGE, FILE_ALIGN = 0x1000, 0x200
PE_AT = 64
DIR64 = 10
# Section characteristics: code / initialised data, and execute / read / write.
CODE, DATA, X, R, W = 0x20, 0x40, 0x2000_0000, 0x4000_0000, 0x8000_0000
DISCARDABLE = 0x0200_0000


def up(n, to):
    return (n + to - 1) & -to


def table(data, off, stride, count, form, what):
    if stride != form.size or off + stride * count > len(data):
        raise ValueError(f"bad {what} table")
    return [form.unpack_from(data, off + i * stride) for i in range(count)]


def base_relocations(targets):
    """The .reloc section: one block a page. Firmware may refuse an image with none, so there is always one."""
    pages = {}
    for t in sorted(targets):
        pages.setdefault(t & -PAGE, []).append(DIR64 << 12 | t % PAGE)
    out = b""
    for page, entries in (pages or {PAGE: []}).items():
        entries += [0] * (len(entries) % 2 or 2 * (not entries))
        out += struct.pack(f"<II{len(entries)}H", page, 8 + 2 * len(entries), *entries)
    return out


def convert(data):
    if len(data) < EHDR.size or data[:7] != b"\x7fELF\x02\x01\x01":
        raise ValueError("expected a little-endian 64-bit ELF")
    _, kind, machine, _, entry, phoff, shoff, _, _, phsize, phnum, shsize, shnum, _ = EHDR.unpack_from(data)
    if kind != 3 or machine not in MACHINES:
        raise ValueError("expected a position-independent ELF for " + "/".join(map(str, MACHINES)))

    segments = []
    for ptype, flags, off, va, _, filesz, memsz, _ in table(data, phoff, phsize, phnum, PHDR, "program header"):
        if ptype != PT_LOAD or memsz == 0:
            continue
        if va % PAGE or va < PAGE or filesz > memsz or off + filesz > len(data) or va + memsz > 1 << 31:
            raise ValueError(f"bad load segment at {va:#x}")
        if flags & PF_W and flags & PF_X:
            raise ValueError(f"the segment at {va:#x} is writable and executable")
        segments.append((va, memsz, flags, bytearray(data[off:off + filesz])))
    segments.sort(key=lambda s: s[0])
    if not segments or any(up(a[0] + a[1], PAGE) > b[0] for a, b in zip(segments, segments[1:])):
        raise ValueError("no load segment, or two that share a page")
    if not any(va <= entry < va + len(body) and flags & PF_X for va, _, flags, body in segments):
        raise ValueError("the entry is not in executable file-backed bytes")

    targets = []
    for _, stype, flags, _, off, size, _, _, _, entsize in table(data, shoff, shsize, shnum, SHDR, "section header"):
        if stype != SHT_RELA or not flags & SHF_ALLOC or not size:
            continue
        for target, info, addend in table(data, off, entsize, size // RELA.size, RELA, "relocation"):
            if info != R_RISCV_RELATIVE:
                raise ValueError(f"relocation kind {info & 0xffffffff} at {target:#x}")
            home = next((s for s in segments if s[0] <= target and target + 8 <= s[0] + len(s[3])), None)
            if home is None:
                raise ValueError(f"relocation at {target:#x}, outside the image's bytes")
            struct.pack_into("<q", home[3], target - home[0], addend)
            targets.append(target)

    names = {PF_X: b".text", PF_W: b".data", 0: b".rdata"}
    sections = [(names[flags & (PF_X | PF_W)], va, memsz, bytes(body),
                 (CODE | X if flags & PF_X else DATA) | R | (W if flags & PF_W else 0))
                for va, memsz, flags, body in segments]
    reloc = base_relocations(targets)
    reloc_va = up(segments[-1][0] + segments[-1][1], PAGE)
    sections.append((b".reloc", reloc_va, len(reloc), reloc, DATA | R | DISCARDABLE))

    headers = up(PE_AT + 4 + 20 + 240 + 40 * len(sections), FILE_ALIGN)
    if headers > PAGE:
        raise ValueError("the headers do not fit in the first page")
    image = up(reloc_va + len(reloc), PAGE)
    raw = lambda s: up(len(s[3]), FILE_ALIGN)
    total = lambda bit: sum(raw(s) for s in sections if s[4] & bit)

    dos = b"MZ".ljust(60, b"\0") + struct.pack("<I", PE_AT)
    # Executable, line numbers and debug information stripped. Relocations are not.
    coff = struct.pack("<4sHHIIIHH", b"PE\0\0", MACHINES[machine], len(sections), 0, 0, 0, 240, 0x0206)
    optional = struct.pack("<HBBIIIII", 0x20B, 0, 0, total(CODE), total(DATA), 0, entry, segments[0][0])
    # Subsystem 10: EFI application. DLL characteristics: NX compatible.
    optional += struct.pack("<QIIHHHHHHIIIIHHQQQQII", 0, PAGE, FILE_ALIGN, 0, 0, 0, 0, 0, 0, 0, image, headers, 0,
                            10, 0x100, 0, 0, 0, 0, 0, 16)
    directories = [(0, 0)] * 16
    directories[5] = (reloc_va, len(reloc))
    optional += b"".join(struct.pack("<II", *d) for d in directories)

    rows, bodies, at = b"", b"", headers
    for s in sections:
        name, va, memsz, body, bits = s
        rows += struct.pack("<8sIIIIIIHHI", name, memsz, va, raw(s), at if body else 0, 0, 0, 0, 0, bits)
        bodies += body.ljust(raw(s), b"\0")
        at += raw(s)
    return (dos + coff + optional + rows).ljust(headers, b"\0") + bodies


if __name__ == "__main__":
    try:
        Path(sys.argv[2]).write_bytes(convert(Path(sys.argv[1]).read_bytes()))
    except (ValueError, struct.error) as e:
        sys.exit(f"elf_to_pe: {sys.argv[1]}: {e}")
