#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""ktest_tap_why, the TAP verdict of ktest_row and x86_ktest_row: an exact list and a `+` list (these at least)
both need a whole run: no stray bail-out, each test reported once, the summary counting what failed.
Run: python3 tests/host/gate-tools-tests/test_ktest_tap_why.py"""
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
PIECE = (REPO / "tools/gate/ci/area/gate-rows.sh").read_text()
FN = "".join(re.search(r"^%s\(\) \{.*?^\}\n" % n, PIECE, re.S | re.M).group(0)
             for n in ("ktest_tap_failed", "ktest_tap_extras", "ktest_tap_why"))
ROWS = (REPO / "tools/gate/rows/records.sh").read_text()


def tap(lines, passed=None, plan=4):
    fails = sum(1 for l in lines if l.startswith("not ok"))
    tail = [] if passed is False else ["# ktest: %d tests, %d passed" % (plan, plan - fails if passed is None else passed)]
    return "\n".join(["1..%d" % plan] + lines + tail) + "\n"


OK4 = ["ok 1 - a", "ok 2 - b", "ok 3 - c", "ok 4 - d"]


def why(log, want, atleast=""):
    with tempfile.NamedTemporaryFile("w", suffix=".log") as f:
        f.write(log)
        f.flush()
        return subprocess.run(["bash", "-c", FN + 'ktest_tap_why "$1" 4 "$2" "$3"', "x", f.name, atleast, want],
                              text=True, stdout=subprocess.PIPE, env={"PATH": "/usr/bin:/bin"}).stdout.strip()


def failing(*names):
    return [("not ok %d - %s" % (i + 1, n)) if n in names else l for i, (l, n) in enumerate(zip(OK4, "abcd"))]


class TapWhy(unittest.TestCase):
    def test_a_clean_run_passes(self):
        self.assertEqual(why(tap(OK4), ""), "")

    def test_an_exact_list_passes_and_fails_by_the_set(self):
        self.assertEqual(why(tap(failing("b")), "b"), "")
        self.assertIn("expected [b]", why(tap(failing("b", "c")), "b"))

    def test_at_least_allows_other_failures(self):
        self.assertEqual(why(tap(failing("b", "c")), "b", "1"), "")
        self.assertIn("expected at least [b]", why(tap(failing("c")), "b", "1"))

    def test_at_least_still_needs_every_test_reported_once(self):
        lines = failing("b", "c")[:3]
        self.assertIn("test 4 reported 0 times", why(tap(lines, passed=1), "b", "1"))
        self.assertIn("test 2 reported 2 times", why(tap(failing("b") + ["not ok 2 - b"], passed=3), "b", "1"))

    def test_at_least_still_needs_the_summary(self):
        self.assertEqual(why(tap(failing("b", "c"), passed=False), "b", "1"), "no matching summary line")
        self.assertEqual(why(tap(failing("b", "c"), passed=3), "b", "1"), "no matching summary line")

    def test_at_least_refuses_a_bail_out_of_another_test(self):
        log = tap(failing("b", "c")[:3] + ["Bail out! ktest: c panicked"], passed=False)
        self.assertIn("the run bailed out", why(log, "b", "1"))
        self.assertEqual(why(tap(failing("b")[:2] + ["Bail out! ktest: b panicked"], passed=False), "b", "1"), "")

    def test_both_ktest_rows_use_it(self):
        self.assertEqual(ROWS.count('why="$(ktest_tap_why "$log" "$plan" "$atleast" "$want")"'), 2)
        self.assertNotIn("no matching summary line", ROWS, "a second copy of the verdict in the rows")

def extras(log, want):
    with tempfile.NamedTemporaryFile("w", suffix=".log") as f:
        f.write(log)
        f.flush()
        return subprocess.run(["bash", "-c", FN + 'ktest_tap_extras "$1" "$2"', "x", f.name, want],
                              text=True, stdout=subprocess.PIPE, env={"PATH": "/usr/bin:/bin"}).stdout


class PlusExtras(unittest.TestCase):
    def test_the_extra_red_tests_are_named(self):
        self.assertEqual(extras(tap(failing("b", "c", "d")), "b"), "      red besides the + list: c d\n")
        self.assertEqual(extras(tap(failing("b", "c") + ["not ok 3 - c # again"]), "b"), "      red besides the + list: c\n")

    def test_none_is_said(self):
        self.assertEqual(extras(tap(failing("b")), "b"), "      red besides the + list: none\n")
        self.assertEqual(extras(tap(failing("b", "c")), "b c"), "      red besides the + list: none\n")

    def test_a_name_inside_another_is_not_it(self):
        log = tap(["ok 1 - a", "not ok 2 - b_long", "ok 3 - c", "ok 4 - d"])
        self.assertEqual(extras(log, "b"), "      red besides the + list: b_long\n")
        self.assertEqual(extras(tap(failing("b")), "b_long b"), "      red besides the + list: none\n")
        self.assertEqual(extras(tap(failing("b", "c")), "b_c"), "      red besides the + list: b c\n")

    def test_a_passing_plus_row_prints_them_and_an_exact_row_does_not_need_to(self):
        line = '            ok; if [ -n "$atleast" ]; then ktest_tap_extras "$log" "$want"; fi\n'
        self.assertEqual(ROWS.count(line), 2)
        for fn in ("ktest_row", "x86_ktest_row"):
            body = re.search(r"^    %s\(\) \{.*?^    \}\n" % fn, ROWS, re.S | re.M).group(0)
            self.assertIn(line, body, fn)
            self.assertIn('case "$want" in +*) atleast=1; want="${want#+}" ;; esac', body, fn)


if __name__ == "__main__":
    unittest.main()
