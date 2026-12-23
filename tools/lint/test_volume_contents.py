#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""volume_contents.py: the recipe lint on the tree and its canary."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import volume_contents  # noqa: E402


class Recipes(unittest.TestCase):
    def test_canary(self):
        self.assertEqual(volume_contents.self_test(), 0)

    def test_tree_is_clean_and_scanned_something(self):
        self.assertEqual(volume_contents.lint(azos_tools.ROOT), [])


if __name__ == "__main__":
    unittest.main()
