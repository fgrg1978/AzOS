# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Drop-in row folders rows/<area>.d/ on the small gate of test_split_rows."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_split_rows import GateCase, gate_rows, row_layout  # noqa: E402


class DropIns(GateCase):
    def add_dropin(self, area="alpha", name="extra", key="extra row", tsv=None, fn="extra"):
        folder = self.parts / f"{area}.d"
        folder.mkdir(exist_ok=True)
        (folder / f"{name}.sh").write_text(f'gate_rows_{fn}() {{\npar "{key}" emit "$1"\n}} # gate rows\n')
        (folder / f"{name}.tsv").write_text(f"{key}\tn1\tkernel/a.rs\n" if tsv is None else tsv)
        text = self.main.read_text()
        if fn != "first":
            text = text.replace('gate_rows_first "$@"\n', f'gate_rows_first "$@"\ngate_rows_{fn} "$@"\n')
        loads = sorted(row_layout.source(row_layout.part_name(rel)) for rel in
                       gate_rows.azos_tools.gate_sources(self.root)[1:])
        old = [line for line in text.splitlines(keepends=True) if line.startswith('. "$CI_GATE_SRC/rows/')]
        self.main.write_text(text.replace("".join(old), "".join(loads)))

    def test_dropin_row_runs_and_is_checked(self):
        self.add_dropin()
        self.assertEqual(gate_rows.check_areas(self.root), 0)
        for before, after in zip(self.before, self.run_gate()):
            self.assertEqual(after.count(b"extra row"), 1)
            self.assertEqual(after.replace(b"extra row", b"").count(b"\n"), before.count(b"\n") + 1)
        self.assertEqual(gate_rows.read_manifest(self.root)["extra row"], ("n1", "kernel/a.rs"))

    def test_dropin_not_sourced(self):
        self.add_dropin()
        self.main.write_text(self.main.read_text().replace(row_layout.source("alpha.d/extra"), ""))
        self.assert_rejected("source every")

    def test_dropin_duplicate_manifest_key(self):
        self.add_dropin(tsv="first\tn1\tkernel/a.rs\n")
        self.assert_rejected("duplicate manifest key first")

    def test_dropin_duplicate_row_key(self):
        self.add_dropin(key="first", tsv="")
        self.assert_rejected("row 'first' is defined in")

    def test_dropin_duplicate_section_name(self):
        self.add_dropin(fn="first")
        self.assert_rejected("duplicate section gate_rows_first")

    def test_dropin_without_table(self):
        self.add_dropin()
        (self.parts / "alpha.d/extra.tsv").unlink()
        self.assert_rejected("matching .sh and .tsv")

    def test_dropin_in_the_wrong_area(self):
        self.add_dropin(area="beta")
        self.assert_rejected("belongs in rows/alpha")

    def test_write_keeps_dropin_rows_in_their_table(self):
        self.add_dropin()
        old = gate_rows.read_manifest(self.root)
        with patch.object(gate_rows.azos_tools, "ROOT", str(self.root)), patch.multiple(
                gate_rows, ROOT=str(self.root), read_manifest=lambda: old, required_deps=lambda r: {}):
            self.assertEqual(gate_rows.write_manifest(), len(old))
        self.assertIn("extra row\tn1", (self.parts / "alpha.d/extra.tsv").read_text())
        self.assertNotIn("extra row", (self.parts / "alpha.tsv").read_text())
        self.assertEqual(gate_rows.check_areas(self.root), 0)

    def test_dropin_part_names(self):
        self.assertEqual(row_layout.part_name("tools/gate/rows/a-b.d/x_1.sh"), "a-b.d/x_1")
        self.assertEqual(row_layout.part_area("a-b.d/x_1"), "a-b")
        with self.assertRaisesRegex(ValueError, "invalid area name"):
            row_layout.source("alpha.d/../x")



if __name__ == "__main__":
    unittest.main()
