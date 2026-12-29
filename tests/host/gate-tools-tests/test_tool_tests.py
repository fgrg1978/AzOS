# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""tools/gate/tool_tests.py on a tree of small test files."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
HEAD = "import os, sys, time, unittest\nclass T(unittest.TestCase):\n"
MAIN = "if __name__ == '__main__':\n    unittest.main()\n"
GOOD = "    def test_good(self):\n        pass\n"


class ToolTestsTests(unittest.TestCase):
    def run_tool(self, files, *args, tools=None, **env):
        with tempfile.TemporaryDirectory() as work:
            where = Path(work, "tests/host/gate-tools-tests")
            where.mkdir(parents=True)
            for name, body in files.items():
                (where / f"{name}.py").write_text(HEAD + body + MAIN)
            for rel, body in (tools or {}).items():
                Path(work, rel).parent.mkdir(parents=True, exist_ok=True)
                Path(work, rel).write_text(body)
            return subprocess.run([sys.executable, "-B", str(ROOT / "tools/gate/tool_tests.py"), "--root", work, *args],
                                  env=dict(os.environ, **env), capture_output=True, text=True)

    CHAIN = {"tools/lint/leaf.py": "X = 1\n", "tools/lint/mid.py": "import leaf\n", "tools/gate/run.sh": "python3 x\n",
             "tools/gate/alone.py": "Y = 2\n"}
    USERS = {"test_mid": "    if False:\n        import mid\n" + GOOD, "test_run": "    R = 'tools/gate/run.sh'\n" + GOOD, "test_other": GOOD}

    def test_a_changed_tool_reaches_the_tests_that_name_it_or_import_its_users(self):
        r = self.run_tool(self.USERS, "--changed", "tools/lint/leaf.py", "--list", tools=self.CHAIN)
        self.assertEqual((r.returncode, r.stdout), (0, "test_mid\n"), r.stderr)
        r = self.run_tool(self.USERS, "--changed", "tools/gate/run.sh", "--list", tools=self.CHAIN)
        self.assertEqual(r.stdout, "test_run\n")

    def test_a_changed_test_reaches_itself_and_a_tool_no_test_reaches_is_said(self):
        r = self.run_tool(self.USERS, "--changed", "tests/host/gate-tools-tests/test_other.py", "tools/gate/alone.py", "--list",
                          tools=self.CHAIN)
        self.assertEqual(r.stdout, "test_other\n")
        self.assertIn("no tool test reaches tools/gate/alone.py", r.stderr)

    def test_any_change_takes_rows_check(self):
        users = dict(self.USERS, test_gate_rows_tree=GOOD)
        r = self.run_tool(users, "--changed", "kernel/src/lib.rs", "--list", tools=self.CHAIN)
        self.assertEqual((r.returncode, r.stdout), (0, "test_gate_rows_tree\n"), r.stderr)

    def test_changed_runs_only_the_reached_files_and_names_their_reds(self):
        users = dict(self.USERS, test_mid="    if False:\n        import mid\n    def test_bad(self):\n        self.fail('leaf moved')\n",
                     test_other="    def test_bad(self):\n        self.fail('not reached')\n")
        r = self.run_tool(users, "--changed", "tools/lint/leaf.py", tools=self.CHAIN)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("RED test_mid: test_bad", r.stdout)
        self.assertNotIn("test_other", r.stdout)
        self.assertIn("1 of 3 files ran, 1 red", r.stdout)

    def test_changed_with_nothing_reached_is_green_and_says_so(self):
        r = self.run_tool(self.USERS, "--changed", "Makefile", tools=self.CHAIN)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("no test file reaches the 1 changed paths", r.stdout)

    def test_a_red_file_is_named_and_counted(self):
        r = self.run_tool({"test_a": GOOD, "test_b": "    def test_bad(self):\n        self.assertEqual(1, 2)\n"})
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("RED test_b: test_bad", r.stdout)
        self.assertNotIn("RED test_a", r.stdout)
        self.assertIn("2 of 2 files ran, 1 red", r.stdout)

    def test_files_left_out_are_counted_and_named(self):
        r = self.run_tool({"test_a": GOOD, "test_b": GOOD, "test_image_overflow": GOOD})
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("2 of 3 files ran, 0 red", r.stdout)
        self.assertIn("left out: test_image_overflow", r.stdout)

    def test_the_file_that_builds_needs_its_option(self):
        r = self.run_tool({"test_a": GOOD, "test_image_overflow": GOOD}, "--builds")
        self.assertIn("2 of 2 files ran, 0 red", r.stdout)

    def test_a_missing_package_is_said(self):
        r = self.run_tool({"test_a": GOOD, "test_b": "    import azos_no_such_package\n" + GOOD})
        self.assertEqual(r.returncode, 2, r.stdout)
        self.assertIn("MISSING PACKAGE azos_no_such_package", r.stdout)
        self.assertIn("not run: test_b", r.stdout)

    def test_a_file_that_runs_no_test_is_red(self):
        r = self.run_tool({"test_a": GOOD, "test_b": GOOD + "sys.exit(0)\n"})
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("RED test_b", r.stdout)

    def test_a_skip_is_printed_with_its_reason(self):
        r = self.run_tool({"test_a": GOOD + "    @unittest.skip('no such tool here')\n    def test_skipped(self):\n        pass\n"})
        self.assertIn("skipped in test_a: 'no such tool here'", r.stdout)

    def test_the_caller_settings_stay_out(self):
        body = "    def test_env(self):\n        self.assertNotIn('KCONFIG_CONFIG', os.environ)\n"
        r = self.run_tool({"test_a": body}, KCONFIG_CONFIG="/some/where.config")
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_a_hung_file_is_red(self):
        r = self.run_tool({"test_a": "    def test_hang(self):\n        time.sleep(8)\n"}, TOOL_TESTS_TIMEOUT_S="1")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("no end after 1 s", r.stdout)

    def test_a_split_file_runs_every_method(self):
        body = GOOD + "    def test_bad(self):\n        self.fail('second method')\n"
        r = self.run_tool({"test_gate_out": body})
        self.assertIn("RED test_gate_out T.test_bad", r.stdout)
        self.assertIn("1 of 1 files ran, 1 red, 2 processes", r.stdout)

    def test_one_case_reads_like_a_host_suite(self):
        files = {"test_a": GOOD + "    def test_bad(self):\n        self.fail()\n"}
        good, bad, none = (self.run_tool(files, "--case", c) for c in ("test_good", "test_bad", "test_absent"))
        self.assertEqual((good.returncode, good.stdout), (0, "test test_a::T::test_good ... ok\n"))
        self.assertEqual(bad.returncode, 1)
        self.assertIn("test test_a::T::test_bad ... FAILED", bad.stdout)
        self.assertEqual(none.returncode, 2)

    def test_a_skipped_case_is_not_ok(self):
        body = "    @unittest.skip('no such tool here')\n    def test_skipped(self):\n        pass\n"
        r = self.run_tool({"test_a": body}, "--case", "test_skipped")
        self.assertEqual(r.stdout, "test test_a::T::test_skipped ... ignored\n")


if __name__ == "__main__":
    unittest.main()
