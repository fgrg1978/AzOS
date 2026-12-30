#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Pack the measured, linked kernel's load segments into the EFI application."""
import hashlib
import struct
import sys
from pathlib import Path


BASE = 0x2000000
KVA = 0xFFFFFFFF80000000
LIMIT = 0x40000000
PHDR = struct.Struct("<IIQQQQQQ")

SHDR = struct.Struct("<IIQQQQIIQQ")
SYM = struct.Struct("<IBBHQQ")


def symbol(data, wanted):
    """The value of the kernel's symbol `wanted`."""
    shoff = struct.unpack_from("<Q", data, 40)[0]
    stride, count = struct.unpack_from("<HH", data, 58)
    if stride != SHDR.size or shoff < 64 or shoff + count * stride > len(data):
        raise ValueError("bad section header table")
    sections = [SHDR.unpack_from(data, shoff + i * stride) for i in range(count)]
    for _, kind, _, _, off, size, link, _, _, entsize in sections:
        if kind != 2:  # SHT_SYMTAB
            continue
        if entsize != SYM.size or size % entsize or off + size > len(data) or link >= count:
            raise ValueError("bad symbol table")
        _, kind, _, _, stroff, strsize, *_ = sections[link]
        if kind != 3 or stroff + strsize > len(data):
            raise ValueError("bad symbol string table")
        strings = data[stroff:stroff + strsize]
        for i in range(off, off + size, entsize):
            name, _, _, shndx, value, _ = SYM.unpack_from(data, i)
            if shndx and strings[name:name + len(wanted) + 1] == wanted + b"\0":
                return value
    raise ValueError(f"missing {wanted.decode()} symbol")


def pack(data):
    if len(data) < 64 or data[:7] != b"\x7fELF\x02\x01\x01" or struct.unpack_from("<H", data, 18)[0] != 62:
        raise ValueError("expected a little-endian x86-64 ELF")
    entry, phoff = struct.unpack_from("<QQ", data, 24)
    stride, count = struct.unpack_from("<HH", data, 54)
    if stride != PHDR.size or phoff < 64 or phoff + count * stride > len(data):
        raise ValueError("bad program header table")
    loads = []
    for i in range(count):
        kind, flags, off, va, pa, filesz, memsz, _ = PHDR.unpack_from(data, phoff + i * stride)
        if kind != 1:
            continue
        if memsz == 0:
            if filesz:
                raise ValueError("file bytes in an empty load segment")
            continue
        if not (BASE <= pa < pa + memsz <= LIMIT and va == pa + KVA and filesz <= memsz and off + filesz <= len(data)):
            raise ValueError("bad load segment")
        loads.append((pa, memsz, filesz, off, flags))
    loads.sort()
    if not loads or loads[0][0] != BASE:
        raise ValueError("bad physical base")
    if any(a + n > b for (a, n, *_), (b, *_) in zip(loads, loads[1:])):
        raise ValueError("overlapping load segments")
    if entry != symbol(data, b"_efi_start"):
        raise ValueError("the entry is not _efi_start: the firmware hands over in 64-bit mode")
    entry -= KVA
    if not any(pa <= entry < pa + filesz and flags & 1 for pa, _, filesz, _, flags in loads):
        raise ValueError("entry must name executable file-backed bytes")
    load_end = max(pa + n for pa, n, *_ in loads)
    if not BASE < symbol(data, b"_kernel_end") - KVA <= load_end:
        raise ValueError("PT_LOAD extent does not cover _kernel_end")
    end = (load_end + 4095) & ~4095
    if end >= LIMIT:
        raise ValueError("no room for the handoff page")
    image = bytearray(max(pa + filesz for pa, _, filesz, _, _ in loads if filesz) - BASE)
    for pa, _, filesz, off, _ in loads:
        if filesz:
            image[pa - BASE:pa - BASE + filesz] = data[off:off + filesz]
    return struct.pack("<QQQ", BASE, end, entry) + image


def write(elf, out):
    """The payload, and beside it the digest the application hands the kernel."""
    payload = pack(Path(elf).read_bytes())
    Path(out).write_bytes(payload)
    Path(f"{out}.sha256").write_bytes(hashlib.sha256(payload).digest())


if __name__ == "__main__":
    write(sys.argv[1], sys.argv[2])
