# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The tables-equivalence proof refuses a lost or added table row, a changed header, a row in an
area that does not own it, an old table path still opened by code, a lost or unexplained Make
prerequisite, a changed recipe and a variable removed while still referenced."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools/gate"))
import tables_equiv


class TablesEquivTests(unittest.TestCase):
    def test_self_test(self):
        self.assertEqual(tables_equiv.self_test(), 0)


if __name__ == "__main__":
    unittest.main()
