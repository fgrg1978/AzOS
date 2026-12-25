#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""azos_records.py — where the kernel's records lie on a disk image.

The kernel keeps its records (the companion-link key, the entropy seed, the device
record, the topology counter floor with the accounts) one sector each, in
TAIL_SECTORS sectors (`kernel/src/reserved_tail.rs`). The device record and the
floor are kept twice (`crates/core/topology/src/paired.rs`):

  MBR or bare FAT32 medium   the last TAIL_SECTORS sectors (the reserved tail)
  GPT medium                 the AzOS records partition, type GUID
                             653ED7AA-51CA-43D8-9AF7-54775962C612
                             (`crates/drivers/block/src/partition.rs`
                             `GPT_RECORDS_GUID`)

A GPT laid out to its end keeps its backup table where the tail would be, so
the provisioning tools (`companion_pin_provision.py`, `seed_provision.py`,
`device_provision.py`) ask `records_start` instead of computing the tail: a
GPT image without a records partition is refused rather than having its
backup header overwritten.
"""
import hashlib
import struct
import uuid
import zlib

SECTOR = 512
# The logical blocks a disk may have: where its GPT header lies, and what the table counts.
BLOCKS = (512, 4096)
TAIL_SECTORS = 16
# The two copies of the device record, and the second copy of the topology floor
# (the first is Kconfig TOPOLOGY_FLOOR_SECTOR).
DEVICE_COPIES = (2, 10)
FLOOR_COPY = 11
# `paired.rs` CONTENT: the bytes of a copy before its generation and tag.
PAIR_CONTENT = 500
RECORDS_GUID_TEXT = "653ED7AA-51CA-43D8-9AF7-54775962C612"
# As it lies in a GPT entry (the first three fields little-endian).
RECORDS_GUID = uuid.UUID(RECORDS_GUID_TEXT).bytes_le


def seal(content: bytes, generation: int) -> bytes:
    """One copy of a paired sector (`paired.rs` `seal`)."""
    body = content[:PAIR_CONTENT].ljust(PAIR_CONTENT, b"\0") + struct.pack("<I", generation)
    return body + hashlib.sha256(body).digest()[:SECTOR - len(body)]


def read_pair(f, start: int, copies):
    """`(sector, generation)` of the newest whole copy, zeros and 0 for a pair
    never written, None when no copy can be chosen (`paired.rs` `read`)."""
    whole, blank = [], 0
    for c in copies:
        f.seek((start + c) * SECTOR)
        s = f.read(SECTOR)
        generation = struct.unpack_from("<I", s.ljust(SECTOR, b"\0"), PAIR_CONTENT)[0]
        if s == bytes(SECTOR):
            blank += 1
        elif generation and s == seal(s, generation):
            whole.append((generation, s))
    if not whole:
        return (bytes(SECTOR), 0) if blank == len(copies) else None
    whole.sort()
    if len(whole) == 2 and whole[0][0] == whole[1][0] and whole[0] != whole[1]:
        return None
    return whole[-1][1], whole[-1][0]


def write_pair(f, start: int, copies, content: bytes, generation: int) -> None:
    """Both copies hold `content`: nothing older is left on the medium."""
    for i, c in enumerate(copies):
        f.seek((start + c) * SECTOR)
        f.write(seal(content, generation + 1 + i))


def change_pair(f, start: int, copies, change) -> None:
    """Both copies hold what `change` makes of the current content. With no copy to choose it gets the first as it
    lies: every record in a sector has a seal of its own."""
    cur = read_pair(f, start, copies)
    if cur is None:
        f.seek((start + copies[0]) * SECTOR)
        cur = f.read(SECTOR), 0
    write_pair(f, start, copies, change(cur[0]), cur[1])


def is_protective_mbr(s0: bytes) -> bool:
    """Sector 0 is an MBR with an 0xEE entry: the medium is GPT."""
    return len(s0) >= SECTOR and s0[510:512] == b"\x55\xaa" and any(
        s0[446 + 16 * i + 4] == 0xEE for i in range(4))


def gpt_records(f, image: str):
    """`(start, sectors)` of the records partition of the GPT medium open in
    `f`, in sectors of 512 bytes also where the table counts logical blocks of
    4 KiB. Exits on a primary header or array whose CRC32 is wrong, and on a
    GPT without exactly one records partition."""
    for block in BLOCKS:
        f.seek(block)
        h = f.read(SECTOR)
        if h[:8] == b"EFI PART":
            break
    hsize = struct.unpack_from("<I", h, 12)[0] if len(h) == SECTOR else 0
    if h[:8] != b"EFI PART" or not 92 <= hsize <= SECTOR:
        raise SystemExit(f"{image}: protective MBR but no GPT header at LBA 1")
    if zlib.crc32(h[:16] + b"\0\0\0\0" + h[20:hsize]) != struct.unpack_from("<I", h, 16)[0]:
        raise SystemExit(f"{image}: GPT header CRC32 mismatch")
    entries_lba, n, esize, crc = struct.unpack_from("<QIII", h, 72)
    f.seek(entries_lba * block)
    arr = f.read(n * esize)
    if len(arr) != n * esize or zlib.crc32(arr) != crc:
        raise SystemExit(f"{image}: GPT entry array CRC32 mismatch")
    found = [struct.unpack_from("<QQ", arr, i * esize + 32)
             for i in range(n) if arr[i * esize:i * esize + 16] == RECORDS_GUID]
    if len(found) != 1:
        raise SystemExit(f"{image}: GPT medium with {len(found)} AzOS records partitions "
                         f"(type {RECORDS_GUID_TEXT}); want one")
    first, last = found[0]
    per = block // SECTOR
    if last < first or (last - first + 1) * per < TAIL_SECTORS:
        raise SystemExit(f"{image}: records partition LBA {first}..{last} holds fewer than "
                         f"{TAIL_SECTORS} sectors")
    return first * per, (last - first + 1) * per


def records_start(image: str, check_fat: bool = False) -> int:
    """The LBA of records sector 0 on `image`. With `check_fat`, a bare
    medium must have a FAT32 boot sector at LBA 0 whose volume ends before
    the tail (the kernel refuses any other tail, so a record written there
    would never be read)."""
    with open(image, "rb") as f:
        f.seek(0, 2)
        size = f.tell()
        if size % SECTOR or size // SECTOR <= TAIL_SECTORS:
            raise SystemExit(f"{image}: size {size} is not a whole number of sectors past the tail")
        f.seek(0)
        s0 = f.read(SECTOR)
        if is_protective_mbr(s0):
            return gpt_records(f, image)[0]
    tail_start = size // SECTOR - TAIL_SECTORS
    if check_fat:
        if s0[510:512] != b"\x55\xaa" or struct.unpack_from("<H", s0, 19)[0] != 0:
            raise SystemExit("sector 0 is not a FAT32 boot sector: cannot tell where the filesystem ends")
        unit = struct.unpack_from("<H", s0, 11)[0]
        if unit not in BLOCKS:
            raise SystemExit(f"a FAT32 volume of {unit}-byte sectors: cannot tell where the filesystem ends")
        tot32 = struct.unpack_from("<I", s0, 32)[0] * unit // SECTOR
        if tot32 > tail_start:
            raise SystemExit(f"the FAT32 volume ({tot32} sectors) reaches the tail (starts at "
                             f"{tail_start}); build the image with headroom first")
    return tail_start
