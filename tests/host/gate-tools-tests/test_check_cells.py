# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""tools/build/check_cells.py: the kernel cells of the official compile check and their make arguments."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools/build"))
import check_cells as cc  # noqa: E402


class CheckCells(unittest.TestCase):
    def test_the_native_and_ktest_cells_are_official_on_every_isa(self):
        out = StringIO()
        with redirect_stdout(out):
            code = cc.self_test()
        self.assertEqual(code, 0, out.getvalue())
        for isa in cc.ISAS:
            for preset in ("generic", "robot"):
                self.assertIn("kernel-%s.native.ktest-%s" % (preset, isa), cc.cells())

    def test_an_unknown_cell_has_no_arguments(self):
        with self.assertRaises(ValueError):
            cc.args("kernel-generic.ktst-x86_64", {})

    def test_the_command_gives_what_the_module_does(self):
        def run(*argv):
            return subprocess.run([sys.executable, ROOT / "tools/build/check_cells.py", *argv], capture_output=True, text=True)
        self.assertEqual(run("list", "riscv64").stdout.split(), cc.cells(("riscv64",)))
        self.assertEqual(run("args", "kernel-x86_64").stdout.split(), " ".join(cc.args("kernel-x86_64")).split())
        self.assertEqual(run("args", "kernel-mips").returncode, 2)


if __name__ == "__main__":
    unittest.main()
