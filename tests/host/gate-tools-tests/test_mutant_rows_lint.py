#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Check the gate and nightly coverage rules without running a mutant."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools/gate"))
import mutant_rows_lint as lint  # noqa: E402


class MutantRows(unittest.TestCase):
    def setUp(self):
        work = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(work)
        self.nightly = self.root / "tools/gate/rows/nightly/mutants.tsv"
        self.nightly.parent.mkdir(parents=True)
        self.rows = self.nightly.parent.parent / "a.sh"
        table = self.root / "tools/test/mutants.tsv"
        table.parent.mkdir(parents=True)
        table.write_text("rowed\ta\tb\tc\ta-tests\tguard\t-\nnight\ta\td\te\tb-tests\tguard\t-\n")
        self.rows.write_text('gate_rows_one() {\n    host_job mutant_row "direct" \\\n        "rowed"\n} # gate rows\n')

    def check(self, root):
        out = StringIO()
        with redirect_stdout(out):
            rc = lint.main([], root)
        return rc, out.getvalue()

    def test_missing_runner_is_red(self):
        for command in ("", "echo python3 tools/gate/nightly_mutants.py",
                        "python3 tools/gate/nightly_mutants.py --list",
                        "python3 tools/gate/nightly_mutants.py --only a-tests"):
            with self.subTest(command=command):
                self.nightly.write_text(f"mutants\t{command}\t-\n" if command else "")
                rc, out = self.check(self.root)
                self.assertEqual(rc, 1)
                self.assertIn("night: nothing runs it", out)
                self.assertNotIn("rowed:", out)

    def test_nightly_covers_unrowed_mutants(self):
        self.nightly.write_text("mutants\tnice -n 15 tools/build/build_slot.sh l1 python3 tools/gate/nightly_mutants.py\t-\n")
        self.assertEqual(self.check(self.root), (0, ""))

    def test_text_is_no_row(self):
        self.rows.write_text(
            'gate_rows_one() {\n'
            '    echo example # host_job mutant_row "comment" rowed\n'
            '    echo \'host_job mutant_row "example" night\'\n'
            '} # gate rows\n'
        )
        rc, out = self.check(self.root)
        self.assertEqual(rc, 1)
        self.assertIn("rowed: nothing runs it", out)
        self.assertIn("night: nothing runs it", out)

    def test_unknown_mutant_is_red(self):
        self.rows.write_text('gate_rows_one() {\n    host_job mutant_row "direct" typo\n} # gate rows\n')
        rc, out = self.check(self.root)
        self.assertEqual(rc, 1)
        self.assertIn("names mutant typo", out)

    def test_tree_has_no_orphans(self):
        self.assertEqual(self.check(REPO), (0, ""))


if __name__ == "__main__":
    unittest.main()
