#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""A host test that returns early on an option (tests/host/host_skip.rs) is told and counted by the suite row,
and fails the option row that sets what it needs; the opposite row's tests do not fail it.
Run: python3 tests/host/gate-tools-tests/test_host_skips.py"""
import re
import subprocess
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
PIECE = (REPO / "tools/gate/ci/area/gate-rows.sh").read_text()
ROWS = (REPO / "tools/gate/rows/topology.sh").read_text()
POOL = (REPO / "tools/gate/rows/actuation-domains.sh").read_text()
MACRO = (REPO / "tests/host/host_skip.rs").read_text()


def fn(text, name):
    return re.search(r"^%s\(\) \{.*?^\}\n" % name, text, re.S | re.M).group(0)


HELPERS = "".join(fn(PIECE, n) for n in ("host_skips", "host_skips_unmet", "host_skips_told"))
FILE = re.search(r"^opt_host_file\(\) \{.*\}\n", ROWS, re.M)[0]
STUBS = ('ok() { echo PASS; }\nbad() { echo FAIL; }\nci_tier_skips() { return 1; }\nopt_host_cfg() { :; }\nzpool_host_cfg() { :; }\n'
         'qgrep() { grep "$@"; }\n'
         'host_cargo() { printf -v "$1" "%s" "$CANNED"; }\nhost_group_cargo() { printf -v "$1" "%s" "$CANNED"; }\nAZOS_OUT=/nonexistent\nREPO_ROOT=/nonexistent\n')
LAZY_OFF = "HOST SKIP topology_tests::lazy_rows::lazy_refused_when_off: needs CONFIG_LAZY_START=n\n"
LAZY_ON = "HOST SKIP topology_tests::lazy_rows::lazy_row_accepted_when_on: needs CONFIG_LAZY_START=y\n"
OK = "test result: ok. 4 passed; 0 failed; 0 ignored\n"


def run(script, canned=""):
    r = subprocess.run(["bash", "-c", STUBS + HELPERS + FILE + fn(ROWS, "opt_host_row") + fn(POOL, "zpool_host_row") + script], text=True,
                       env={"PATH": "/usr/bin:/bin", "CANNED": canned}, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return r.stdout


class HostSkips(unittest.TestCase):
    def test_the_macro_writes_the_line_the_gate_reads(self):
        self.assertIn('"HOST SKIP {}: needs {}\\n"', MACRO)
        self.assertIn("::std::io::stderr()", MACRO, "a print! line is captured by libtest and never reaches the gate")

    def test_a_suite_row_tells_and_counts_its_skips(self):
        out = run('host_skips_told "$CANNED"', LAZY_ON + LAZY_OFF + OK)
        self.assertIn("2 tests did not run here", out)
        self.assertIn("lazy_rows::lazy_row_accepted_when_on: needs CONFIG_LAZY_START=y", out)

    def test_a_suite_without_skips_says_nothing(self):
        self.assertEqual(run('host_skips_told "$CANNED"', OK), "")

    def test_an_option_row_whose_test_skips_fails(self):
        out = run('opt_host_row "lazy on" topology-tests CONFIG_INSPECT=y+CONFIG_LAZY_START=y lazy_', LAZY_ON + OK)
        self.assertIn("FAIL", out)
        self.assertIn("lazy_row_accepted_when_on", out)

    def test_the_opposite_rows_tests_do_not_fail_an_option_row(self):
        out = run('opt_host_row "lazy on" topology-tests CONFIG_INSPECT=y+CONFIG_LAZY_START=y lazy_', LAZY_OFF + OK)
        self.assertIn("PASS", out)
        self.assertNotIn("FAIL", out)

    def test_a_need_the_row_does_not_set_fails_it(self):
        canned = "HOST SKIP s::m::t: needs CONFIG_LAZY_START=y+CONFIG_OTHER=y\n" + OK
        self.assertIn("FAIL", run('opt_host_row "lazy on" topology-tests CONFIG_LAZY_START=y lazy_', canned))

    def test_a_symbol_prefix_is_not_the_symbol(self):
        canned = "HOST SKIP s::m::t: needs CONFIG_LAZY=y\n" + OK
        self.assertIn("FAIL", run('opt_host_row "lazy on" topology-tests CONFIG_LAZY_START=n lazy_', canned))

    def test_a_pool_row_passes_with_exactly_its_tests(self):
        for canned, says in ((OK, "PASS"), (OK.replace("4", "3"), "FAIL"), ("HOST SKIP s::m::a: needs CONFIG_X=y\n" + OK, "FAIL")):
            self.assertIn(says, run('zpool_host_row "pool" a b c d', canned))

    def test_rows_that_set_other_lines_have_other_files(self):
        one, two, again = run("for l in CONFIG_A=y CONFIG_A=y+CONFIG_B=y CONFIG_A=y; do opt_host_file s $l; done").split()
        self.assertEqual(one, again)
        self.assertNotEqual(one, two)


if __name__ == "__main__":
    unittest.main()
