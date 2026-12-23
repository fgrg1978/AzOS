#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""tools/build/python_ok.py: the interpreter picker accepts only one that has tomllib."""
import os
import subprocess
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import python_ok  # noqa: E402

HAS_TOMLLIB = sys.version_info >= (3, 11)


class PythonOk(unittest.TestCase):
    def test_an_interpreter_without_tomllib_is_refused(self):
        with mock.patch.dict(sys.modules, {"tomllib": None}):
            self.assertFalse(python_ok.ok())

    def test_tomllib_is_all_it_asks_for(self):
        self.assertEqual(python_ok.ok(), HAS_TOMLLIB)

    def test_the_exit_status_follows(self):
        rc = subprocess.run([sys.executable, os.path.join(HERE, "python_ok.py")]).returncode
        self.assertEqual(rc, 0 if HAS_TOMLLIB else 1)


if __name__ == "__main__":
    unittest.main()
