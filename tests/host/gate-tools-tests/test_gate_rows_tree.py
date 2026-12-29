# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The gate's own tables pass tools/gate/gate_rows.py --check."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[3]


class TreeTests(unittest.TestCase):
    def test_rows_tables_pass_check(self):
        r = subprocess.run([sys.executable, "-B", "tools/gate/gate_rows.py", "--check"], cwd=ROOT,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.assertEqual(r.returncode, 0, r.stdout)


if __name__ == "__main__":
    unittest.main()
