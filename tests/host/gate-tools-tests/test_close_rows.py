#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""close_rows.py: every robot-kernel boot row is decided once, and the kept list is every other row of the gate.
Run: python3 tests/host/gate-tools-tests/test_close_rows.py"""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools/lib"))
sys.path.insert(0, str(REPO / "tools/gate"))
import close_rows  # noqa: E402

TOOL = REPO / "tools/gate/close_rows.py"


class Tree(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rs, cls.areas, cls.robot = close_rows.gate_state()
        cls.table, cls.bad = close_rows.read_table()

    def test_the_table_decides_every_candidate(self):
        self.assertEqual(self.bad, [])
        self.assertEqual(close_rows.check(self.rs, self.areas, self.robot, self.table), [])

    def test_an_undecided_candidate_is_refused(self):
        out = next(k for k, (v, _) in self.table.items() if v == "out")
        less = {k: v for k, v in self.table.items() if k != out}
        bad = close_rows.check(self.rs, self.areas, self.robot, less)
        self.assertEqual(len(bad), 1)
        self.assertIn("in neither list", bad[0])

    def test_a_host_suite_cannot_be_set_aside(self):
        host = next(r["key"] for r in self.rs if "-h" in r["flags"] and self.areas.get(r["key"]) in close_rows.ROBOT_AREAS)
        bad = close_rows.check(self.rs, self.areas, self.robot, dict(self.table, **{host: ("out", "x")}))
        self.assertEqual(len(bad), 1, bad)

    def test_kept_is_every_row_less_the_out_rows(self):
        labels, _ = close_rows.static_labels()
        keys = close_rows.kept(self.rs, labels, self.table)
        out = {k for k, (v, _) in self.table.items() if v == "out"}
        self.assertTrue(out)
        self.assertFalse(out & set(keys))
        self.assertEqual(len(keys), len(set(keys)))
        self.assertTrue({r["key"] for r in self.rs} - out <= set(keys))
        robot_builds = [k for k in labels if "robot" in k]
        self.assertTrue(robot_builds and set(robot_builds) <= set(keys), "the robot kernel's own rows stay")

    def test_the_cli_writes_the_list_and_judges_a_run(self):
        with tempfile.TemporaryDirectory() as d:
            kept = Path(d) / "rows"
            run = subprocess.run([sys.executable, "-B", str(TOOL), "--kept", str(kept)], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            first = kept.read_text().splitlines()[0]
            out = next(k for k, (v, _) in self.table.items() if v == "out")
            log = Path(d) / "log"
            log.write_text("  %s...  ok\n  %s...  skipped (CI_TIER=rows)\n" % (first, out))
            self.assertEqual(subprocess.run([sys.executable, "-B", str(TOOL), "--log", str(log)]).returncode, 0)
            log.write_text("  %s...  skipped (CI_TIER=rows)\n" % first)
            self.assertEqual(subprocess.run([sys.executable, "-B", str(TOOL), "--log", str(log)],
                                            capture_output=True).returncode, 1, "a kept row skipped is in neither list")

    def test_self_test(self):
        self.assertEqual(subprocess.run([sys.executable, "-B", str(TOOL), "--self-test"], capture_output=True).returncode, 0)


if __name__ == "__main__":
    unittest.main()
