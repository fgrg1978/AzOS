# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Host tests of the size and control kernel cells of mk/lints.mk, read from `make -n` (nothing is built).  Run: python3 tests/host/gate-tools-tests/test_size_cells.py"""
import os
import re
import subprocess
import tempfile
import unittest

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../.."))
DEF = "config/defconfigs/robot-sbc-riscv64-dev+qemu+%s+gui.config"


def plan(target, out):
    r = subprocess.run(["make", "-n", target, "AZOS_OUT=" + out], cwd=ROOT, capture_output=True, text=True, check=True)
    return re.sub(r"\\\n\s*", " ", r.stdout)


class SizeCells(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.out = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_size_cell_is_the_native_cell(self):
        text = plan("size-kernel", self.out)
        self.assertIn("cp " + DEF % "native", text)
        self.assertNotIn(DEF % "linux", text)

    def test_control_cell_keeps_the_personality(self):
        text = plan("control-kernel-riscv64", self.out)
        self.assertIn("cp " + DEF % "linux", text)
        self.assertIn("CONFIG_KERNEL_LTO_THIN=y", text)

    def test_control_is_not_the_size_kernel(self):
        text = plan("native-not-unix", self.out)
        control = re.search(r"control=(\S+)", text).group(1)
        self.assertIn("control-riscv64", control)
        self.assertNotIn("/target/size/", control)
        self.assertIn("--target-dir %s/target/control-riscv64" % self.out, text)

    def test_native_cell_adds_no_config_line(self):
        text = plan("native-kernel-riscv64", self.out)
        self.assertNotIn("CONFIG_KERNEL_LTO_THIN", text)


if __name__ == "__main__":
    unittest.main()
