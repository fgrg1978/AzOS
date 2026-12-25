#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Build the gate's partitioned disk images (GPT: records partition).

Usage: make_parted_disk.py [--gpt [--4kn] [--esp] [--id TEXT] [--vol VOL.img | --raw SECTORS | --swap SECTORS] [--packages GUID VOL.img]] SRC.img OUT.img

SRC is one of the Makefile's bare FAT32 images (a `mkfs.fat` superfloppy:
the FAT32 boot sector at LBA 0). Without `--gpt`, OUT is a classic-MBR medium:

  LBA 0                  MBR, two primary entries
  LBA 2048               partition 0, type 0x0C: SRC's FAT32 volume, exactly
                         its BPB `tot_sec32` sectors
  after it               partition 1, type 0xDA (non-filesystem data): 64
                         zeroed sectors
  last 16 sectors        the reserved tail `kernel/src/reserved_tail.rs` keeps
                         (TAIL_SECTORS), inside no partition,
                         copied from SRC's own tail: it holds the device
                         record CONFIG.SIG v2 is bound to, so the
                         volume's signed CONFIG.INI stays this device's

With `--gpt`, OUT is a GPT medium laid out to its end, as gdisk and Linux
lay one out (so it has no reserved tail: the backup table is there):

  LBA 0                  protective MBR (one 0xEE entry)
  LBA 1, 2..33           primary GPT header and its 128 x 128 B entry array
  LBA 2048               partition 0, Microsoft basic data: SRC's FAT32
                         volume, exactly its `tot_sec32` sectors
  after it               partition 1, the AzOS records partition
                         (`tools/image/azos_records.py` RECORDS_GUID), TAIL_SECTORS
                         sectors, copied from SRC's tail as above
  last 33 sectors        the backup entry array and, on the last sector, the
                         backup GPT header

With `--vol VOL.img` (VOL's bytes) or `--raw SECTORS` (zeroed sectors) partition
1 is that, of type Linux filesystem data, right after partition 0, and the
records partition is partition 2. With `--swap SECTORS` it is SECTORS zeroed ones
of type Linux swap with SWAP_ID, the GUID the built-in topology's `[swap.main]` row
names (Kconfig `MM_SWAP_PARTITION`). It is the same in every image: a machine with two
such disks swaps to its boot disk's.

With `--packages GUID VOL.img` a last partition after the records one, of type
Linux filesystem data, holds VOL's bytes and has the GUID given: the package
volume, by the name the topology's `[volume.pkg]` row has for it (Kconfig
`PKG_VOLUME_PARTITION`). A machine with two such disks mounts its boot disk's.

With `--4kn` the table is one of a disk of 4096-byte logical blocks: each of its
structures is on a block of its own and every LBA counts blocks. The volume
keeps its 512-byte sectors, at the same byte offset (1 MiB).

With `--esp` partition 0 is an EFI system partition: SRC then holds the
application the firmware starts next to the system's own files, and the kernel
finds them on the partition it was loaded from.

The GUIDs come from SRC's content: the same content gives the same image, and
two images have GUIDs of their own. A GUID is what the kernel knows its boot
partition by, and what a grant (`block.gpt.<GUID>`) or a volume row names one
by, so an image written to more than one disk of a machine needs
`--id TEXT`, another text for each. So does one whose content names a partition
of its own (`[storage] root`, `[volume.NAME]`), which the content cannot do.

The volume's own `hidd_sec` is left as mkfs wrote it: the kernel locates the
volume from the table it parses, never from that field.
"""
import hashlib
import os
import struct
import sys
import uuid
import zlib

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "."))
from azos_records import RECORDS_GUID, SECTOR, TAIL_SECTORS

BASE = 2048
MBR_RAW_SECTORS = 64
GPT_ENTRIES = 128
GPT_ENTRY = 128
BASIC_DATA_GUID = uuid.UUID("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7").bytes_le
LINUX_DATA_GUID = uuid.UUID("0FC63DAF-8483-4772-8E79-3D69D8477DE4").bytes_le
SWAP_GUID = uuid.UUID("0657FD6D-A4AB-43C4-84E5-0933C86F1BC8").bytes_le
SWAP_ID = uuid.UUID("46f929c9-28c6-54c3-bc77-3af0febf27b9").bytes_le
ESP_GUID = uuid.UUID("C12A7328-F81F-11D2-BA4B-00A0C93EC93B").bytes_le


def stable_guid(what, ident):
    """The GUID of `what` in the image `ident` names: the same every time."""
    return uuid.uuid5(uuid.NAMESPACE_URL, f"azos:make_parted_disk:{ident}:{what}").bytes_le


def mbr_entry(mbr, i, ty, start, n):
    o = 446 + 16 * i
    mbr[o] = 0x00
    mbr[o + 1 : o + 4] = b"\xfe\xff\xff"   # CHS unused: LBA addressing
    mbr[o + 4] = ty
    mbr[o + 5 : o + 8] = b"\xfe\xff\xff"
    struct.pack_into("<II", mbr, o + 8, start, n)


def gpt_header(my, alt, first_usable, last_usable, entries_lba, array_crc, ident, block):
    h = bytearray(block)
    struct.pack_into("<8sIIIIQQQQ16sQIII", h, 0, b"EFI PART", 0x00010000, 92, 0, 0,
                     my, alt, first_usable, last_usable, stable_guid("disk", ident), entries_lba,
                     GPT_ENTRIES, GPT_ENTRY, array_crc)
    struct.pack_into("<I", h, 16, zlib.crc32(h[:92]))
    return h


def gpt_entry(arr, i, ty, first, last, name, ident, guid=None):
    o = i * GPT_ENTRY
    struct.pack_into("<16s16sQQQ", arr, o, ty, guid or stable_guid(f"part{i}", ident), first, last, 0)
    n = name.encode("utf-16-le")
    arr[o + 56 : o + 56 + len(n)] = n


def gpt_image(vol, second, swap, tail, kind, ident, block, packages=None):
    """Every LBA here counts blocks of `block` bytes, as the disk's own table does."""
    def blocks(size):
        if size % block:
            sys.exit(f"{size} bytes are not whole {block}-byte blocks")
        return size // block

    base, tot, tail_n = blocks(BASE * SECTOR), blocks(len(vol)), blocks(TAIL_SECTORS * SECTOR)
    if second is not None:
        second += b"\0" * (-len(second) % block)
    second_n = blocks(len(second or b""))
    pkg_guid, pkg = packages or (None, b"")
    pkg_n = blocks(len(pkg))
    array_n = blocks(GPT_ENTRIES * GPT_ENTRY)
    rec = base + tot + second_n
    pkg_at = rec + tail_n
    last_usable = pkg_at + pkg_n - 1
    total = last_usable + 1 + array_n + 1
    first_usable = 2 + array_n
    backup_array = total - 1 - array_n
    arr = bytearray(GPT_ENTRIES * GPT_ENTRY)
    gpt_entry(arr, 0, kind, base, base + tot - 1, "AZOS FAT32", ident)
    if swap:
        gpt_entry(arr, 1, SWAP_GUID, base + tot, rec - 1, "AZOS SWAP", ident, SWAP_ID)
    elif second is not None:
        gpt_entry(arr, 1, LINUX_DATA_GUID, base + tot, rec - 1, "AZOS VOLUME", ident)
    records = 1 if second is None else 2
    gpt_entry(arr, records, RECORDS_GUID, rec, pkg_at - 1, "AZOS RECORDS", ident)
    if pkg:
        gpt_entry(arr, records + 1, LINUX_DATA_GUID, pkg_at, last_usable, "AZOS PACKAGES", ident, pkg_guid)
    crc = zlib.crc32(arr)

    mbr = bytearray(SECTOR)
    mbr_entry(mbr, 0, 0xEE, 1, min(total - 1, 0xFFFFFFFF))
    mbr[510:512] = b"\x55\xaa"

    img = bytearray(total * block)

    def put(lba, data):
        img[lba * block : lba * block + len(data)] = data

    put(0, mbr)
    put(1, gpt_header(1, total - 1, first_usable, last_usable, 2, crc, ident, block))
    put(2, arr)
    put(base, vol)
    if second is not None:
        put(base + tot, second)
    if tail is not None:
        put(rec, tail)
    put(pkg_at, pkg)
    put(backup_array, arr)
    put(total - 1, gpt_header(total - 1, 1, first_usable, last_usable, backup_array, crc, ident, block))
    more = "" if second is None else f"part 1 LBA {base + tot}+{second_n}, "
    more_pkg = f"packages LBA {pkg_at}+{pkg_n}, " if pkg else ""
    return img, (f"GPT: part 0 LBA {base}+{tot}, {more}records LBA {rec}+{tail_n}, {more_pkg}"
                 f"backup header LBA {total - 1}, {total} blocks of {block} B")


def mbr_image(vol, tot, tail):
    p1 = BASE + tot
    n1 = MBR_RAW_SECTORS
    total = p1 + n1 + TAIL_SECTORS
    mbr = bytearray(SECTOR)
    mbr_entry(mbr, 0, 0x0C, BASE, tot)
    mbr_entry(mbr, 1, 0xDA, p1, n1)
    mbr[510:512] = b"\x55\xaa"
    img = bytearray(total * SECTOR)
    img[:SECTOR] = mbr
    img[BASE * SECTOR : BASE * SECTOR + len(vol)] = vol
    if tail is not None:
        img[-TAIL_SECTORS * SECTOR:] = tail
    return img, f"part 0 LBA {BASE}+{tot}, part 1 LBA {p1}+{n1}, {total} sectors"


def main():
    args = sys.argv[1:]
    gpt = args[:1] == ["--gpt"]
    if gpt:
        args = args[1:]
    kind, ident, block = BASIC_DATA_GUID, None, SECTOR
    if gpt and args[:1] == ["--4kn"]:
        block, args = 4096, args[1:]
    if gpt and args[:1] == ["--esp"]:
        kind, args = ESP_GUID, args[1:]
    if gpt and args[:1] == ["--id"] and len(args) > 1:
        ident, args = "id:" + args[1], args[2:]
    second, swap = None, False
    if gpt and args[:1] == ["--vol"] and len(args) > 1:
        second, args = open(args[1], "rb").read(), args[2:]
    elif gpt and args[:1] in (["--raw"], ["--swap"]) and len(args) > 1:
        swap = args[0] == "--swap"
        second, args = bytes(int(args[1]) * SECTOR), args[2:]
    packages = None
    if gpt and args[:1] == ["--packages"] and len(args) > 2:
        try:
            guid = uuid.UUID(args[1]).bytes_le
        except ValueError:
            sys.exit(f"--packages: {args[1]} is no GUID")
        packages, args = (guid, open(args[2], "rb").read()), args[3:]
    if len(args) != 2 or second == b"" or (packages and not packages[1]):
        sys.exit("usage: make_parted_disk.py [--gpt [--4kn] [--esp] [--id TEXT] [--vol VOL.img | --raw SECTORS | --swap SECTORS] [--packages GUID VOL.img]] SRC.img OUT.img")
    src, out = args
    data = open(src, "rb").read()
    boot = data[:SECTOR]
    if boot[510:512] != b"\x55\xaa" or boot[82:90] != b"FAT32   ":
        sys.exit(f"{src}: LBA 0 is not a FAT32 boot sector")
    tot = struct.unpack_from("<I", boot, 32)[0]
    if tot == 0 or tot * SECTOR > len(data):
        sys.exit(f"{src}: tot_sec32 {tot} does not fit the file")
    vol = data[: tot * SECTOR]
    tail = None
    if len(data) >= (tot + TAIL_SECTORS) * SECTOR:
        tail = data[-TAIL_SECTORS * SECTOR:]
    if ident is None:
        ident = "content:" + hashlib.sha256(data).hexdigest()
    img, what = gpt_image(vol, second, swap, tail, kind, ident, block, packages) if gpt else mbr_image(vol, tot, tail)
    with open(out, "wb") as f:
        f.write(img)
    print(f"[DISK] partitioned image: {out} ({what})")


if __name__ == "__main__":
    main()
