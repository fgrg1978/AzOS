#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""A host test that returns because a program of the host is missing (tests/host/host_tool.rs) is told by its row,
recorded with its tool, counted by the gate's summary, and an error under a mutant; it is never an option skip.
Run: python3 tests/host/gate-tools-tests/test_host_tool.py"""
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools/test"))
import mutate  # noqa: E402

PIECE = (REPO / "tools/gate/ci/area/gate-rows.sh").read_text()
TEMPLATE = (REPO / "tools/gate/ci/ci_check.sh.in").read_text()
MACRO = (REPO / "tests/host/host_tool.rs").read_text()


def fn(name):
    return re.search(r"^%s\(\) \{.*?^\}\n" % name, PIECE, re.S | re.M).group(0)


LIB = "".join(fn(n) for n in ("host_skips", "host_skips_told", "host_tool_skips", "host_tool_told",
                              "ci_tool_skips_report", "test_host"))
STUBS = ('ok() { echo PASS; }\nbad() { echo FAIL; }\nci_tier_skips() { return 1; }\nqgrep() { grep "$@"; }\n'
         'ci_debug_dump() { :; }\nhost_cargo() { printf -v "$1" "%s" "$CANNED"; }\n')
PASSED = "test result: ok. 3 passed; 0 failed; 0 ignored\n"
TOOL = ("HOST SKIP python::tool_builds_a_set: lacks tool python3-cryptography\n"
        "HOST SKIP python::a_tampered_package_is_refused_by_both: lacks tool python3-cryptography\n"
        "HOST SKIP interop::ssh_logs_in: lacks tool openssh-client\n")


def run(script, canned="", log=""):
    env = {"PATH": "/usr/bin:/bin", "CANNED": canned, "CI_TOOL_SKIP_LOG": log}
    out = subprocess.run(["bash", "-c", "set -uo pipefail\n" + STUBS + LIB + script], text=True, capture_output=True,
                         env=env, stdin=subprocess.DEVNULL)
    assert out.returncode == 0, out.stderr
    return out.stdout


class Row(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.log = os.path.join(self.tmp.name, "tool_skips.tsv")
        open(self.log, "w").close()

    def tearDown(self):
        self.tmp.cleanup()

    def test_a_passing_suite_names_what_a_missing_tool_left_out(self):
        out = run('test_host "pkg: host suite" /nonexistent', TOOL + PASSED, self.log)
        self.assertIn("PASS", out)
        self.assertIn("3 tests did not run here, a host tool is missing:", out)
        self.assertIn("python::tool_builds_a_set: lacks tool python3-cryptography", out)
        rows = open(self.log).read().splitlines()
        self.assertEqual(sorted(rows), sorted([
            "pkg: host suite\tinterop::ssh_logs_in\topenssh-client",
            "pkg: host suite\tpython::a_tampered_package_is_refused_by_both\tpython3-cryptography",
            "pkg: host suite\tpython::tool_builds_a_set\tpython3-cryptography"]))

    def test_a_suite_without_tool_skips_says_nothing(self):
        out = run('test_host "pkg: host suite" /nonexistent', PASSED, self.log)
        self.assertIn("PASS", out)
        self.assertNotIn("host tool", out)
        self.assertEqual(open(self.log).read(), "")

    def test_the_summary_counts_by_tool(self):
        run('test_host "a" /nonexistent; test_host "b" /nonexistent', TOOL + PASSED, self.log)
        out = run("ci_tool_skips_report", log=self.log)
        self.assertIn("Host tests not run, a tool missing: 6 (openssh-client 2, python3-cryptography 4; rows: ", out)

    def test_no_summary_without_skips(self):
        self.assertEqual(run("ci_tool_skips_report", log=self.log), "")
        self.assertEqual(run("ci_tool_skips_report", log=""), "")

    def test_a_tool_skip_is_no_option_skip(self):
        self.assertEqual(run('host_skips "$CANNED" || :', TOOL), "")
        self.assertEqual(run('host_tool_skips "$CANNED" || :', "HOST SKIP s::t: needs CONFIG_X=y\n"), "")
        self.assertEqual(run('host_tool_skips "$CANNED"', TOOL).count("lacks tool"), 3)


class Driver(unittest.TestCase):
    def test_the_driver_keeps_the_log_and_prints_the_summary(self):
        self.assertIn('CI_TOOL_SKIP_LOG="$CI_LOG_ABS/tool_skips.tsv"\n: >"$CI_TOOL_SKIP_LOG"\n', TEMPLATE)
        self.assertRegex(TEMPLATE, r"\nci_console_report\nci_tool_skips_report\n")
        for name in ("host_tool_skips", "host_tool_told", "ci_tool_skips_report"):
            self.assertIn("#@fn %s\n" % name, TEMPLATE)


class Macro(unittest.TestCase):
    def test_the_line_the_gate_reads(self):
        self.assertIn('"HOST SKIP {}: lacks tool {}\\n"', MACRO)
        self.assertIn("::std::io::stderr()", MACRO)
        self.assertIn("thread::current()", MACRO)
        self.assertIn("return $($ret)?;", MACRO)

    def test_the_suites_say_it_and_print_no_bare_skip(self):
        host = REPO / "tests/host"
        for rel in ("pkg-tests/src/python.rs", "pkg-tests/src/update.rs", "sshd-tests/src/interop.rs",
                    "tpm-tests/tests/swtpm.rs"):
            text = (host / rel).read_text()
            self.assertIn("host_lacks_tool!(", text, rel)
            self.assertNotRegex(text, r'eprintln!\("(?:skipped|SKIP)', rel)
        for rel in ("pkg-tests/src/lib.rs", "sshd-tests/src/lib.rs", "tpm-tests/tests/swtpm.rs"):
            self.assertIn('#[macro_use]\n#[path = "../../host_tool.rs"]\nmod host_tool;', (host / rel).read_text(), rel)


class Mutant(unittest.TestCase):
    def test_a_tool_skip_under_the_mutant_is_an_error(self):
        out = ("HOST SKIP m::t: lacks tool swtpm\ntest m::t ... ok\n\nsuccesses:\n\n---- m::t stdout ----\n\n\n"
               "successes:\n    m::t\n\ntest result: ok.\n")
        self.assertEqual(mutate.judge(out, "t", 0),
                         (False, "error: with the mutant, test t returned early: this host lacks the tool swtpm"))
        self.assertIsNone(mutate.returned_early(out, "other"))


if __name__ == "__main__":
    unittest.main()
