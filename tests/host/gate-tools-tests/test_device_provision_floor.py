# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The topology floor tools/sign/device_provision.py writes.  Run: python3 tests/host/gate-tools-tests/test_device_provision_floor.py"""
import os
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../.."))
TOOL = os.path.join(ROOT, "tools/sign/device_provision.py")
SECTORS = 8192
TAIL = 16
FLOOR_AT = (SECTORS - TAIL + 3) * 512


class SetFloor(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.image = os.path.join(self.td.name, "disk.img")
        with open(self.image, "wb") as f:
            f.truncate(SECTORS * 512)
            f.seek(11)  # a FAT32 volume that ends before the tail
            f.write(struct.pack("<H", 512))
            f.seek(32)
            f.write(struct.pack("<I", SECTORS - TAIL))
            f.seek(510)
            f.write(b"\x55\xaa")

    def tool(self, *args):
        return subprocess.run([sys.executable, TOOL, self.image, *args], capture_output=True, text=True, check=False)

    def shown(self):
        return self.tool("--show", "--topo-floor").stdout.strip()

    def poke(self, at, data):
        with open(self.image, "r+b") as f:
            f.seek(FLOOR_AT + at)
            f.write(data)

    def test_damaged_floor_is_written_again(self):
        self.poke(0, b"KTPF garbage")
        self.poke(64, b"accounts")
        self.assertEqual(self.shown(), "absent")
        self.assertEqual(self.tool("--set-topo-floor", "7").returncode, 0)
        self.assertEqual(self.shown(), "topo-floor 7")
        with open(self.image, "rb") as f:
            f.seek(FLOOR_AT + 64)
            self.assertEqual(f.read(8), b"accounts", "the account record beside it stays")

    def test_a_provisioned_device_has_a_floor(self):
        self.assertEqual(self.tool().returncode, 0)
        self.assertEqual(self.shown(), "topo-floor 0")
        self.tool("--set-topo-floor", "7")
        self.assertEqual(self.tool().returncode, 0)
        self.assertEqual(self.shown(), "topo-floor 7", "a new device record keeps it")

    def test_floor_never_goes_down(self):
        self.tool("--set-topo-floor", "7")
        self.assertEqual(self.tool("--set-topo-floor", "6").returncode, 2)
        self.assertEqual(self.tool("--set-topo-floor", str(2 ** 64 - 1)).returncode, 2)
        self.assertEqual(self.shown(), "topo-floor 7")


if __name__ == "__main__":
    unittest.main()
