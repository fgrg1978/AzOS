# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""What the packer and the linker of the system images hold about the words an image calls its program through, by the checks of
their own test scripts."""

from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[3]


class SystemImageCalls(unittest.TestCase):
    def packer(self, number):
        """The packer's checks of one number, all of them run."""
        r = subprocess.run([sys.executable, str(ROOT / "tools/image/test_sysimage_pack.py")], capture_output=True, text=True)
        self.assertEqual(r.stderr, "")
        self.assertEqual([line for line in r.stdout.splitlines() if line.startswith(f"FAIL {number}:")], [])

    def test_clients_have_one_upcall_table(self):
        self.packer(1)

    def test_upcalls_are_code_of_the_program(self):
        self.packer(8)

    def test_layout_gives_upcalls_their_own_pages(self):
        r = subprocess.run([sys.executable, str(ROOT / "tools/build/test_sysimage_link.py"),
                            "SysimageLink.test_upcall_slots_have_their_own_pages"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == "__main__":
    unittest.main()
