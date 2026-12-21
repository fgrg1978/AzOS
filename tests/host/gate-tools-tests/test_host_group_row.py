#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""host_group_row passes only when cargo exits 0, some test ran, and no test binary reports a failure.
Run: python3 tests/host/gate-tools-tests/test_host_group_row.py"""
from pathlib import Path
import re
import subprocess
import sys
import unittest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools/lib"))
import azos_tools  # noqa: E402
import gate_rows  # noqa: E402

PASS = "running 2 tests\ntest a::x ... ok\ntest a::y ... ok\n\ntest result: ok. 2 passed; 0 failed; 0 ignored\n"
NONE = "running 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored\n"
ONE_FAILS = "running 1 test\ntest a::z ... FAILED\n\ntest result: FAILED. 0 passed; 1 failed; 0 ignored\n"

STUBS = r"""
ci_tier_skips() { return 1; }
host_cargo() { printf -v "$1" '%s' "$STUB_OUT"; return "$STUB_RC"; }
ok() { echo VERDICT-OK; }
bad() { echo VERDICT-BAD; }
AZOS_OUT=/nonexistent REPO_ROOT=/nonexistent
"""


class HostGroupRow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        script = azos_tools.gate_text(REPO)
        cls.lib = STUBS + re.search(r"^qgrep\(\) \{.*$", script, re.M)[0] + "\n" + gate_rows.functions(script)["host_group_row"][2]

    def verdict(self, out, rc):
        run = subprocess.run(["bash", "-c", self.lib + '\nhost_group_row "row" suite filter'],
                             env={"PATH": "/usr/bin:/bin", "STUB_OUT": out, "STUB_RC": str(rc)},
                             text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(run.returncode, 0, run.stderr)
        return "OK" if "VERDICT-OK" in run.stdout else "BAD" if "VERDICT-BAD" in run.stdout else run.stdout

    def test_a_clean_run_passes(self):
        self.assertEqual(self.verdict(PASS, 0), "OK")

    def test_a_failing_cargo_exit_is_red(self):
        self.assertEqual(self.verdict(PASS, 101), "BAD")

    def test_a_failure_in_a_later_binary_is_red(self):
        self.assertEqual(self.verdict(PASS + ONE_FAILS, 0), "BAD")

    def test_a_failed_test_line_is_red(self):
        self.assertEqual(self.verdict(PASS + "test b::w ... FAILED\n", 0), "BAD")

    def test_a_failed_summary_alone_is_red(self):
        self.assertEqual(self.verdict(PASS + "test result: FAILED. 0 passed; 1 failed; 0 ignored\n", 0), "BAD")

    def test_no_test_ran_is_red(self):
        self.assertEqual(self.verdict(NONE, 0), "BAD")


if __name__ == "__main__":
    unittest.main()
