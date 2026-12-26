# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Host tests of the size and control kernel cells of mk/lints.mk, read from `make -n` (nothing is built).  Run: python3 tests/host/gate-tools-tests/test_size_cells.py"""
import contextlib
import io
import os
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../.."))
DEF = "config/defconfigs/robot-sbc-riscv64-dev+qemu+%s+gui.config"
sys.path.insert(0, os.path.join(ROOT, "tools/lint"))
import size_budget  # noqa: E402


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


class ProgramNumbers(unittest.TestCase):
    """Which numbers of tools/lint/size_programs.tsv hold the programs of a configuration."""

    def test_the_self_test_of_the_budget_passes(self):
        said = io.StringIO()
        with contextlib.redirect_stdout(said):
            rc = size_budget.self_test()
        self.assertEqual(rc, 0, said.getvalue())

    def test_the_server_installer_has_its_own_number(self):
        sizes = size_budget.read_programs(os.path.join(ROOT, size_budget.PROGRAMS))[0]
        self.assertIn("pkgd", size_budget.own_numbers(sizes, "riscv64/server"))
        for isa in size_budget.ISAS:
            cell = size_budget.cell_of(isa, os.path.join(ROOT, f"config/defconfigs/server-server-{isa}-dev+qemu.config"))
            self.assertEqual(cell, isa + "/server")
            self.assertLess(sizes[isa, "pkgd"][1], 400, "the generic number")

    def test_the_check_names_the_configuration(self):
        for isa in size_budget.ISAS:
            for what in ("check", "update"):
                with open(os.path.join(ROOT, "mk/lints.mk")) as f:
                    recipe = f.read().partition(f"size-{what}-programs-$(1): $$(SIZE")[2].splitlines()[1]
                self.assertIn("--config '$$(KCONFIG_CONFIG)'", recipe)


if __name__ == "__main__":
    unittest.main()
