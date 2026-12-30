#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Synthetic linked ELF fixtures for the EFI image packer."""
import hashlib
import runpy
import struct
import tempfile
import unittest
from pathlib import Path

packer = runpy.run_path(str(Path(__file__).resolve().parents[3] / "arch/x86_64/boot/efi_payload.py"))
BASE, KVA, PHDR, SHDR, SYM, pack = (packer[n] for n in ("BASE", "KVA", "PHDR", "SHDR", "SYM", "pack"))
write = packer["write"]


def elf(segments, entry=BASE, end=None, firmware_entry=None):
    data = bytearray(4096)
    data[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<H", data, 18, 62)
    struct.pack_into("<QQ", data, 24, KVA + entry, 64)
    struct.pack_into("<HH", data, 54, PHDR.size, len(segments))
    for i, (pa, off, filesz, memsz, flags) in enumerate(segments):
        PHDR.pack_into(data, 64 + i * PHDR.size, 1, flags, off, KVA + pa,
                       pa, filesz, memsz, 4096)
    if end is None:
        end = max(pa + memsz for pa, _, _, memsz, _ in segments)
    struct.pack_into("<Q", data, 40, 2048)
    struct.pack_into("<HH", data, 58, SHDR.size, 3)
    SHDR.pack_into(data, 2048 + SHDR.size, 0, 2, 0, 0, 2304, 2 * SYM.size, 2, 0, 8, SYM.size)
    SHDR.pack_into(data, 2048 + 2 * SHDR.size, 0, 3, 0, 0, 2400, 25, 0, 0, 1, 0)
    SYM.pack_into(data, 2304, 1, 0, 0, 1, KVA + end, 0)
    SYM.pack_into(data, 2304 + SYM.size, 13, 0, 0, 1, KVA + (entry if firmware_entry is None else firmware_entry), 0)
    data[2400:2424] = b"\0_kernel_end\0_efi_start"
    data[2424] = 0
    data[512:516] = b"CODE"
    return data


class EfiPayload(unittest.TestCase):
    def test_bss_reserved(self):
        result = pack(elf([(BASE, 512, 4, 4096, 5), (BASE + 4096, 1024, 0, 8192, 6)]))
        self.assertEqual(struct.unpack_from("<QQQ", result), (BASE, BASE + 12288, BASE))
        self.assertEqual(result[24:], b"CODE")

    def test_digest_is_of_the_written_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, out = Path(tmp, "kernel"), Path(tmp, "payload")
            source.write_bytes(elf([(BASE, 512, 4, 4096, 5)]))
            write(source, out)
            self.assertEqual(out.read_bytes(), pack(source.read_bytes()))
            self.assertEqual(Path(f"{out}.sha256").read_bytes(), hashlib.sha256(out.read_bytes()).digest())

    def test_stack_outside_segment_refused_even_inside_rounded_page(self):
        with self.assertRaisesRegex(ValueError, "_kernel_end"):
            pack(elf([(BASE, 512, 4, 4095, 5)], end=BASE + 4096))

    def test_missing_kernel_end_refused(self):
        data = elf([(BASE, 512, 4, 4096, 5)])
        data[2401] = ord("X")
        with self.assertRaisesRegex(ValueError, "missing _kernel_end"):
            pack(data)

    def test_another_entry_refused(self):
        with self.assertRaisesRegex(ValueError, "not _efi_start"):
            pack(elf([(BASE, 512, 4, 4096, 5)], firmware_entry=BASE + 1))

    def test_bad_segments_refused(self):
        cases = [
            elf([(BASE, 512, 4, 4096, 4)]),
            elf([(BASE, 512, 4, 4096, 5), (BASE + 2048, 1024, 0, 8192, 6)]),
            elf([(BASE, 4095, 4, 4096, 5)]),
            elf([(BASE, 512, 4, 4096, 5)], entry=BASE + 4096),
            elf([(BASE, 512, 4, 4096, 5), (BASE + 8192, 1024, 4, 0, 4)]),
        ]
        for data in cases:
            with self.assertRaises(ValueError):
                pack(data)


if __name__ == "__main__":
    unittest.main()
