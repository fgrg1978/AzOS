# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The split-equivalence proof refuses a lost row, a changed tier or command, an undeclared edit,
a part that selects fewer lints, a scope-changing wrapper line and a forged owner line."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools/gate"))
import split_equiv


class SplitEquivTests(unittest.TestCase):
    def test_self_test(self):
        self.assertEqual(split_equiv.self_test(), 0)


if __name__ == "__main__":
    unittest.main()
