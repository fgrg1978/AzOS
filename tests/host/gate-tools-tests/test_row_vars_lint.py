#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Shell fixtures and the zero baseline for the gate row variable lint."""
from pathlib import Path
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools/gate"))
import row_vars_lint as lint  # noqa: E402


class RowVars(unittest.TestCase):
    def test_reads_other_section(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            rows = root / "tools/gate/rows"
            dropin = rows / "a.d"
            dropin.mkdir(parents=True)
            engine = root / "tools/gate/ci"
            engine.mkdir()
            (engine / "ci_check.sh.in").write_text(
                'ENGINE=1\nunrelated() { local SHARED=unused; }\n'
            )
            (rows / "a.sh").write_text(
                'gate_rows_one() {\n'
                '    SHARED=1\n'
                '    SHARED=2 cmd\n'
                '    local PRIVATE=1\n'
                '} # gate rows\n'
            )
            (dropin / "b.sh").write_text(
                'gate_rows_two() {\n'
                '    OWN=1\n'
                '    par "y" row "$SHARED" "$OWN" "$ENGINE" "${PRIVATE:-}"\n'
                '} # gate rows\n'
            )
            self.assertEqual(lint.problems(root), [
                "tools/gate/rows/a.d/b.sh: gate_rows_two reads $SHARED, set only by gate_rows_one: "
                "a run without that section reads it empty"
            ])
            (rows / "a.sh").write_text('SHARED=1\n')
            self.assertEqual(lint.problems(root), [])

    def test_recognizes_shell_assignments(self):
        scan = lint.Scan(
            'A=1\nlocal B=2 C\nD=3 cmd "$E"\nfor F in x; do :; done\n'
            'read -d "" -u 3 G H <target\nprintf -v I "%s" y\n: "${J:=1}"\nexport K=1\n'
            'if [ -n "$E" ]; then M=1; fi\nN="a b" O=2\n{ P=1; }\n'
            'declare -g Q=1\ncase "$E" in a) R=(x) S="$(cmd y)" ;; esac\n'
            'f() { local U=1; }\nU+=(x)\n'
        )
        self.assertEqual(scan.kinds["local"], {"B", "C", "U"})
        self.assertEqual(scan.kinds["prefix"], {"D"})
        self.assertEqual({name for name, kind in scan.sets.items() if kind == "global"}, set("AFGHIJKMNOPQRS"))

    def test_ignores_literal_dollars(self):
        scan = lint.Scan(
            "x=\"the gate's row $A ${B:-} ${#C}\" '$D' \\$E\n"
            'F=$(cmd "$G" \'$H\')\n'
            "# $I\ncat <<'EOF'\n$J\nEOF\ncat <<EOF\n$K\nEOF\n"
        )
        self.assertEqual(scan.reads, set("ABCGK"))

    def test_tree_has_zero_findings(self):
        self.assertEqual(lint.problems(REPO), [])


if __name__ == "__main__":
    unittest.main()
