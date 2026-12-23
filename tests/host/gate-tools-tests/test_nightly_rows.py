#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The runner of the nightly rows (tools/gate/nightly_rows.py) on rows of its own.
Run: python3 tests/host/gate-tools-tests/test_nightly_rows.py"""
import contextlib
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools/gate"))
import nightly_rows  # noqa: E402


class NightlyRows(unittest.TestCase):
    def run_rows(self, text, stop=False):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "a.tsv").write_text(text)
            if stop:
                (Path(d) / "STOP").touch()
            out = io.StringIO()
            with patch.object(nightly_rows, "ROWS", Path(d)), patch.object(nightly_rows, "STOP", Path(d) / "STOP"), \
                    patch.object(nightly_rows.out_dir, "out_root", lambda: d), contextlib.redirect_stdout(out):
                rc = nightly_rows.main([])
            logs = {p.name: p.read_text() for p in (Path(d) / "nightly-rows").glob("*.log")}
            return rc, out.getvalue(), logs

    def test_a_red_row_does_not_stop_the_next(self):
        rc, out, logs = self.run_rows("# c\none\techo a; exit 3\trep.tsv\ntwo rows\techo b\t-\n")
        self.assertEqual(rc, 1)
        self.assertIn("one... FAIL: exit 3", out)
        self.assertIn("(report: rep.tsv)", out)
        self.assertIn("two rows... ok\nnightly rows: 1 of 2 ok", out)
        self.assertEqual(logs, {"one.log": "a\n", "two-rows.log": "b\n"})

    def test_green_rows_are_green(self):
        self.assertEqual(self.run_rows("one\ttrue\t-\n")[0], 0)

    def test_a_held_row_is_red(self):
        rc, out, logs = self.run_rows("one\techo ran\t-\n", stop=True)
        self.assertEqual((rc, logs), (1, {}))
        self.assertIn("held by STOP-LAUNCH, it did not run", out)

    def test_no_row_is_red(self):
        self.assertEqual(self.run_rows("# nothing\n")[0], 1)
        with self.assertRaises(SystemExit):
            self.run_rows("one\ttrue\n")

    def test_the_rows_of_the_tree_name_their_programs(self):
        rows = nightly_rows.rows(nightly_rows.ROWS)
        self.assertIn("topology: rows spawn under every defconfig", {r[0] for r in rows})
        for key, command, _ in rows:
            programs = [w for w in command.split() if w.startswith("tools/")]
            self.assertTrue(programs, key)
            for p in programs:
                self.assertTrue((REPO / p).exists(), f"{key}: {p}")


if __name__ == "__main__":
    unittest.main()
