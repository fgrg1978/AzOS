# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Use the image-table entry point, including the manager's BSS and stack request."""

from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

TOOL = Path(__file__).resolve().parents[3] / "userspace/image_hashes.py"


class ManagerLayout(unittest.TestCase):
    def test_table_tracks_the_resident_image(self):
        with tempfile.TemporaryDirectory() as work:
            elf = Path(work) / "manager.elf"
            table = Path(work) / "table.rs"
            header = bytearray(64)
            header[:6] = b"\x7fELF\x02\x01"
            struct.pack_into("<Q", header, 32, 64)
            struct.pack_into("<HH", header, 54, 56, 3)
            for size in (4096, 4097):
                headers = [(1, 0x200000, 32), (1, 0x202000, size), (0x6474e551, 0, 16384)]
                elf.write_bytes(header + b"".join(struct.pack("<IIQQQQQQ", kind, 0, 0, va, 0, 0, n, 0)
                                                   for kind, va, n in headers))
                subprocess.run([sys.executable, TOOL, table, f"COMPMGR.ELF={elf}", f"WHY.ELF={elf}"], check=True)
                self.assertIn(f'b"WHY.ELF" => Some((({0x200000}, {0x202000 + size}, 16384), {elf.stat().st_size}))', table.read_text())
                self.assertIn(f"Some(({0x200000}, {0x202000 + size}, 16384))", table.read_text())

    def test_missing_image_names_its_program(self):
        with tempfile.TemporaryDirectory() as work:
            table = Path(work) / "table.rs"
            r = subprocess.run([sys.executable, TOOL, table, f"WHY.ELF={work}/absent"],
                               capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("missing WHY.ELF", r.stderr)
            self.assertFalse(table.exists())


if __name__ == "__main__":
    unittest.main()
