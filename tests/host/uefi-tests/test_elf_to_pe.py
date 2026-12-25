#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""arch/uefi/boot/elf_to_pe.py on synthetic static-pie ELFs, its output loaded back the way firmware does."""
import runpy
import struct
import unittest
from pathlib import Path

m = runpy.run_path(str(Path(__file__).resolve().parents[3] / "arch/uefi/boot/elf_to_pe.py"))
EHDR, PHDR, SHDR, RELA, convert = (m[n] for n in ("EHDR", "PHDR", "SHDR", "RELA", "convert"))
RX, RO, RW = 5, 4, 6
TEXT, DATA = (0x1000, b"CODE" * 4, 0x10, RX), (0x2000, bytes(24), 0x1800, RW)


def elf(segments=(TEXT, DATA), relocations=(), entry=0x1004, machine=243, kind=3):
    data = bytearray(EHDR.size + PHDR.size * len(segments))
    heads = []
    for va, body, memsz, flags in segments:
        heads.append((1, flags, len(data), va, va, len(body), memsz, 0x1000))
        data += body
    rela = len(data)
    data += b"".join(RELA.pack(*r) for r in relocations)
    shoff = len(data)
    data += bytes(SHDR.size) + SHDR.pack(0, 4, 2, 0, rela, RELA.size * len(relocations), 0, 0, 8, RELA.size)
    EHDR.pack_into(data, 0, b"\x7fELF\x02\x01\x01", kind, machine, 1, entry, EHDR.size, shoff, 0, EHDR.size,
                   PHDR.size, len(segments), SHDR.size, 2, 0)
    for i, h in enumerate(heads):
        PHDR.pack_into(data, EHDR.size + i * PHDR.size, *h)
    return bytes(data)


def load(pe, base=0):
    """`(memory, entry, sections)` after placing the image at `base` and applying its base relocations."""
    at = struct.unpack_from("<I", pe, 60)[0]
    assert pe[:2] == b"MZ" and pe[at:at + 4] == b"PE\0\0"
    machine, count, _, _, _, optional, traits = struct.unpack_from("<HHIIIHH", pe, at + 4)
    assert (machine, optional, traits & 1) == (0x5064, 240, 0), "RISC-V 64, relocations not stripped"
    opt = at + 24
    assert struct.unpack_from("<H", pe, opt)[0] == 0x20B and struct.unpack_from("<H", pe, opt + 68)[0] == 10
    entry, image, headers = (struct.unpack_from("<I", pe, opt + o)[0] for o in (16, 56, 60))
    memory = bytearray(image)
    memory[:headers] = pe[:headers]
    sections = []
    for i in range(count):
        name, vsize, va, raw, ptr, _, _, _, _, bits = struct.unpack_from("<8sIIIIIIHHI", pe, opt + optional + 40 * i)
        assert va % 0x1000 == 0 and ptr % 0x200 == 0 and va + vsize <= image and ptr + raw <= len(pe)
        memory[va:va + min(raw, vsize)] = pe[ptr:ptr + min(raw, vsize)]
        sections.append((name.rstrip(b"\0"), va, bits >> 29))
    off, size = struct.unpack_from("<II", pe, opt + 112 + 5 * 8)
    end = off + size
    while off < end:
        page, block = struct.unpack_from("<II", memory, off)
        assert block % 4 == 0
        for (e,) in struct.iter_unpack("<H", memory[off + 8:off + block]):
            assert e >> 12 in (0, 10)
            if e >> 12 == 10:
                where = page + (e & 0xFFF)
                struct.pack_into("<Q", memory, where, struct.unpack_from("<Q", memory, where)[0] + base)
        off += block
    return memory, entry, sections


class ElfToPe(unittest.TestCase):
    def test_sections_keep_permissions(self):
        memory, entry, sections = load(convert(elf()))
        self.assertEqual((entry, memory[0x1000:0x1010]), (0x1004, b"CODE" * 4))
        self.assertEqual(sections, [(b".text", 0x1000, 0b011), (b".data", 0x2000, 0b110), (b".reloc", 0x4000, 0b010)])

    def test_relocations_follow_base(self):
        rows = [(0x2000, 3, 0x1008), (0x2010, 3, 0x2004), (0x2008, 3, 0x1000)]
        memory, _, _ = load(convert(elf(relocations=rows)), base=0x9000_0000)
        got = struct.unpack_from("<3Q", memory, 0x2000)
        self.assertEqual(got, (0x9000_1008, 0x9000_1000, 0x9000_2004))

    def test_no_relocations_still_a_block(self):
        pe = convert(elf())
        off = struct.unpack_from("<I", pe, 60)[0] + 24 + 112 + 5 * 8
        self.assertEqual(struct.unpack_from("<I", pe, off + 4)[0], 12)

    def test_refusals(self):
        for name, bad in {
            "writable and executable": elf([(0x1000, b"CODE" * 4, 0x10, 7)]),
            "share a page": elf([TEXT, (0x1000, b"", 8, RO)]),
            "bad load segment": elf([(0x1800, b"CODE" * 4, 0x10, RX)]),
            "relocation kind 2": elf(relocations=[(0x2000, 2, 0)]),
            "outside the image's bytes": elf(relocations=[(0x2018, 3, 0)]),
            "the entry": elf(entry=0x2000),
            "position-independent": elf(kind=2),
            "for 243": elf(machine=62),
            "64-bit ELF": b"\x7fELF\x01\x01\x01" + bytes(64),
        }.items():
            with self.subTest(name), self.assertRaisesRegex(ValueError, name):
                convert(bad)


if __name__ == "__main__":
    unittest.main()
