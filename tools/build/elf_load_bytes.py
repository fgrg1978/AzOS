#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The bytes the loadable segments of ELF64 files map (the sum of PT_LOAD p_memsz).

The user LTO rows (tools/gate/rows/build-gate.sh) record it per class for N binaries, the
footprint one process of each binary maps before it touches a page.

    python3 tools/build/elf_load_bytes.py FILE...      the total on stdout
    python3 tools/build/elf_load_bytes.py --self-test
"""

import struct
import sys
import tempfile

PT_LOAD = 1


def load_bytes(path):
    with open(path, "rb") as f:
        head = f.read(64)
        if head[:4] != b"\x7fELF" or head[4] != 2 or head[5] != 1:
            raise ValueError(f"{path}: not a little-endian ELF64 file")
        phoff = struct.unpack_from("<Q", head, 32)[0]
        entsize, count = struct.unpack_from("<HH", head, 54)
        f.seek(phoff)
        total = 0
        for _ in range(count):
            ph = f.read(entsize)
            if struct.unpack_from("<I", ph, 0)[0] == PT_LOAD:
                total += struct.unpack_from("<Q", ph, 40)[0]
        return total


def elf(segments):
    head = bytearray(64)
    head[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<Q", head, 32, 64)
    struct.pack_into("<HH", head, 54, 56, len(segments))
    body = b""
    for kind, memsz in segments:
        ph = bytearray(56)
        struct.pack_into("<I", ph, 0, kind)
        struct.pack_into("<Q", ph, 40, memsz)
        body += ph
    return bytes(head) + body


def self_test():
    with tempfile.NamedTemporaryFile() as a, tempfile.NamedTemporaryFile() as b:
        a.write(elf([(PT_LOAD, 4096), (6, 99999), (PT_LOAD, 8192)]))
        b.write(b"not an elf" + bytes(64))
        a.flush()
        b.flush()
        if load_bytes(a.name) != 12288:
            print("elf_load_bytes self-test FAILED: the sum is not the PT_LOAD memsz of the file")
            return 1
        try:
            load_bytes(b.name)
        except ValueError:
            pass
        else:
            print("elf_load_bytes self-test FAILED: a file that is not an ELF64 was read")
            return 1
    print("elf_load_bytes self-test ok")
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        sys.exit(self_test())
    print(sum(load_bytes(p) for p in sys.argv[1:]))
