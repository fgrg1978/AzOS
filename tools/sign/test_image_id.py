#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Host vectors and a two-link reproducibility check with the RISC-V kernel script."""

import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
from image_id import measure  # noqa: E402

ROOT = Path(azos_tools.ROOT)
TOOL = ROOT / "tools/sign/image_id.py"
GOLDEN = "a0a88baf5b68b73dae7a35e7b3774455feb5ee8efc6a093a24d915c377b796c1"


def vector(va=0x80000000, pa=0x10000):
    data = bytearray(0x300)
    data[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI3QI6H", data, 16, 3, 62, 1, va, 64, 0x200, 0, 64, 56, 2, 64, 3, 1)
    struct.pack_into("<II6Q", data, 64, 1, 5, 0x100, va, pa, 9, 16, 16)
    struct.pack_into("<II6Q", data, 120, 1, 4, 0x120, va + 0x1000, pa + 0x2000, 36, 36, 16)
    data[0x100] = 0x90
    data[0x120:0x144] = b"ab" + bytes(range(32)) + b"cd"
    names = b"\0.shstrtab\0.azos_image_id\0"
    data[0x150:0x150 + len(names)] = names
    struct.pack_into("<II4QII2Q", data, 0x240, 1, 3, 0, 0, 0x150, len(names), 0, 0, 1, 0)
    struct.pack_into("<II4QII2Q", data, 0x280, 11, 1, 2, va + 0x1002, 0x122, 32, 0, 0, 1, 0)
    return data


def cli(path, *args, check=True):
    return subprocess.run([sys.executable, TOOL, *args, path], capture_output=True, text=True, check=check)


class ImageIdTests(unittest.TestCase):
    def test_slide_and_runtime_text_patch(self):
        for va, pa in [(0x80000000, 0x10000), (0xffff800040000000, 0x80000000)]:
            data = vector(va, pa)
            offset, digest = measure(data)
            self.assertEqual(digest.hex(), GOLDEN)
            data[offset:offset + 32] = digest
            text = data[0x100:0x109]
            rodata = data[0x120:0x144]
            struct.pack_into("<Q", text, 1, va + 0x1000)  # loader applies a relative relocation
            text[0] = 0xcc  # text patch
            self.assertEqual(rodata[2:34].hex(), GOLDEN)
            data[0x100:0x109] = text
            self.assertNotEqual(measure(data)[1], digest)

    def test_embed_verify_and_mutations(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "kernel"
            original = vector()
            path.write_bytes(original)
            self.assertEqual(cli(path).stdout.strip(), GOLDEN)
            cli(path, "--embed")
            expected = original.copy()
            expected[0x122:0x142] = bytes.fromhex(GOLDEN)
            self.assertEqual(path.read_bytes(), expected)
            cli(path, "--verify")
            for pos in (0x100, 0x143, 64 + 4, 120 + 24, 0x122, 0x180):
                with self.subTest(offset=pos):
                    changed = expected.copy()
                    changed[pos] ^= 1
                    path.write_bytes(changed)
                    self.assertEqual(cli(path).stdout.strip() == GOLDEN, pos in (0x122, 0x180))
                    self.assertEqual(cli(path, "--verify", check=False).returncode == 0, pos == 0x180)

    def test_invalid_reservation_never_written(self):
        for field, value in [(0, 0), (4, 8), (8, 0), (16, 0), (24, 0x141), (32, 31)]:
            with self.subTest(field=field), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "bad.elf"
                data = vector()
                struct.pack_into("<I" if field < 8 else "<Q", data, 0x280 + field, value)
                path.write_bytes(data)
                self.assertNotEqual(cli(path, "--embed", check=False).returncode, 0)
                self.assertEqual(path.read_bytes(), data)

    def test_reproducible_links(self):
        sysroot = Path(subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip())
        host = subprocess.check_output(["rustc", "-vV"], text=True).split("host: ")[1].splitlines()[0]
        linker = sysroot / "lib/rustlib" / host / "bin/rust-lld"
        ids = []
        with tempfile.TemporaryDirectory() as tmp:
            for i, base in enumerate((0x80000000, 0x80000000, 0xa0000000)):
                build = Path(tmp) / str(i)
                build.mkdir()
                (build / "azos_ram.ld").write_text(f"AZOS_DRAM_BASE = {base}; AZOS_RAM_BYTES = 0x1000000;")
                source = 'define void @_start() section ".text.boot" { ret void }'
                subprocess.run([linker.with_name("llc"), "-mtriple=riscv64", "-filetype=obj", "-o", "boot.o"],
                               cwd=build, input=source, text=True, check=True)
                subprocess.run([linker, "-flavor", "gnu", "-L", ROOT, "-T", ROOT / "arch/riscv/boot/linker.ld",
                                "boot.o", "-o", "kernel"], cwd=build, check=True)
                path = build / "kernel"
                cli(path, "--embed")
                cli(path, "--verify")
                ids.append(cli(path).stdout.strip())
        self.assertEqual(ids, [ids[0]] * 3)


if __name__ == "__main__":
    unittest.main()
