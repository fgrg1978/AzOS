# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""gate_rows.py --check on made-up checks and a small gate: an error in one place leaves the rest judged."""
import contextlib
import io
import unittest
from unittest.mock import patch

import test_split_rows
from test_split_rows import gate_rows


def said(call):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        status = call()
    return status, out.getvalue()


class CheckTests(unittest.TestCase):
    def check(self, **checks):
        quiet = {name: lambda: 0 for name in gate_rows.CHECKS}
        with patch.multiple(gate_rows, **dict(quiet, **checks)):
            return said(lambda: gate_rows.main(["--check"]))

    def test_stopped_check_hides_none(self):
        def stops():
            raise FileNotFoundError("rows/a.tsv")

        def finds():
            print("a later finding")
            return 1
        for at, name in enumerate(gate_rows.CHECKS):
            with self.subTest(check=name):
                last = gate_rows.CHECKS[-1] if at + 1 < len(gate_rows.CHECKS) else gate_rows.CHECKS[0]
                status, out = self.check(**{name: stops, last: finds})
                self.assertEqual(status, 1)
                self.assertIn(f"{name} stopped: FileNotFoundError: rows/a.tsv", out)
                self.assertIn("a later finding", out)
                self.assertEqual(self.check(**{name: stops})[0], 1)
        self.assertEqual(self.check(), (0, ""))

    def test_check_runs_every_one(self):
        there = {n for n in vars(gate_rows) if n.startswith("check_")} - {"check_all"}
        self.assertEqual(there, set(gate_rows.CHECKS))


class AreaTests(test_split_rows.GateCase):
    def test_missing_table_hides_none(self):
        (self.parts / "alpha.d").mkdir()
        (self.parts / "alpha.d/alone.tsv").write_text("")
        self.assertEqual(said(lambda: gate_rows.check_areas(self.root)),
                         (1, "gate_rows: rows/alpha.d/alone needs a matching .sh and .tsv\n"))
        src, dst = (self.parts / p for p in ("beta.tsv", "alpha.tsv"))
        dst.write_text(dst.read_text().replace("first\t", "renamed\t") + src.read_text())
        src.write_text("")
        status, out = said(lambda: gate_rows.check_areas(self.root))
        self.assertEqual(status, 1)
        self.assertIn("rows/alpha.d/alone needs a matching .sh and .tsv", out)
        self.assertIn("row keys disagree: first; renamed", out)
        self.assertIn("'loop rv' belongs in rows/beta", out)


if __name__ == "__main__":
    unittest.main()
