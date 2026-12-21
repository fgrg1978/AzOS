#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Compute, embed or verify the SHA-256 image id of an AzOS ELF64-LE kernel.

In program-header table order, append one record per PT_LOAD. A record is
the little-endian Elf64_Phdr (type:u32, flags:u32, offset:u64, vaddr:u64,
paddr:u64, filesz:u64, memsz:u64, align:u64), then exactly filesz bytes
from offset in the linked file. Encode vaddr and paddr relative to the
minimum PT_LOAD vaddr and paddr respectively. Replace the 32 file bytes of
.azos_image_id with zeros. There is no prefix, padding between records, BSS
extension or runtime relocation. SHA-256 digests are stored in byte order
as printed by hexdigest().
"""

import argparse
import hashlib
from pathlib import Path
import struct
import sys

PHDR = struct.Struct("<IIQQQQQQ")
SHDR = struct.Struct("<IIQQQQIIQQ")
NAME = b".azos_image_id\0"
ID_SIZE = 32


def table(data, offset, stride, count, layout):
    if stride != layout.size or offset < 64 or offset + count * stride > len(data):
        raise ValueError("invalid ELF header table")
    return [layout.unpack_from(data, offset + i * stride) for i in range(count)]


def measure(data):
    if len(data) < 64 or data[:7] != b"\x7fELF\x02\x01\x01":
        raise ValueError("expected an ELF64 little-endian kernel")
    phoff, shoff = struct.unpack_from("<QQ", data, 32)
    phsize, phnum, shsize, shnum, names_index = struct.unpack_from("<5H", data, 54)
    loads = [p for p in table(data, phoff, phsize, phnum, PHDR) if p[0] == 1]
    sections = table(data, shoff, shsize, shnum, SHDR)
    if names_index >= shnum or sections[names_index][1] != 3:
        raise ValueError("missing section name table")
    names_off, names_len = sections[names_index][4:6]
    if names_off + names_len > len(data):
        raise ValueError("truncated section name table")
    names = data[names_off:names_off + names_len]
    slots = [s for s in sections if names.startswith(NAME, s[0])]
    if len(slots) != 1:
        raise ValueError("expected one .azos_image_id section")
    slot = slots[0]
    _, kind, flags, addr, start, size, *_ = slot
    end = start + size
    if kind != 1 or not flags & 2 or size != ID_SIZE:
        raise ValueError(".azos_image_id must be 32 allocated PROGBITS bytes")

    # Embedding must only overwrite the reserved bytes, even on a bad input.
    occupied = [(0, 64), (phoff, phnum * phsize), (shoff, shnum * shsize)]
    occupied.extend((s[4], s[5]) for s in sections if s is not slot and s[1] != 8)
    if any(n and start < off + n and off < end for off, n in occupied):
        raise ValueError(".azos_image_id overlaps ELF metadata or another section")
    containing = [p for p in loads if p[5] and start < p[2] + p[5] and p[2] < end]
    if len(containing) != 1:
        raise ValueError(".azos_image_id needs one file-backed PT_LOAD mapping")
    _, _, off, va, _, filesz, _, _ = containing[0]
    if not (off <= start and end <= off + filesz and addr == va + start - off):
        raise ValueError(".azos_image_id disagrees with its PT_LOAD mapping")

    vbase = min(p[3] for p in loads)
    pbase = min(p[4] for p in loads)
    digest = hashlib.sha256()
    view = memoryview(data)
    for typ, flags, off, va, pa, filesz, memsz, align in loads:
        if off + filesz > len(data) or filesz > memsz:
            raise ValueError("invalid PT_LOAD extent")
        digest.update(PHDR.pack(typ, flags, off, va - vbase, pa - pbase, filesz, memsz, align))
        if off <= start and end <= off + filesz:
            digest.update(view[off:start])
            digest.update(bytes(ID_SIZE))
            digest.update(view[end:off + filesz])
        else:
            digest.update(view[off:off + filesz])
    return start, digest.digest()


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--embed", action="store_true", help="write the digest into the kernel")
    mode.add_argument("--verify", action="store_true", help="fail if the stored digest is stale")
    parser.add_argument("elf", type=Path)
    args = parser.parse_args()
    with args.elf.open("r+b" if args.embed else "rb") as f:
        data = f.read()
        offset, digest = measure(data)
        stored = data[offset:offset + ID_SIZE]
        if args.embed and stored != digest:
            f.seek(offset)
            f.write(digest)
        elif args.verify and stored != digest:
            raise ValueError(f"{args.elf}: stale .azos_image_id")
        elif not args.embed and not args.verify:
            print(digest.hex())


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        sys.exit(f"image_id: {error}")
