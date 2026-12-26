# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Exercise the real migration and Bash dispatch on a small gate."""
import contextlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools/gate"))
import gate_rows
import row_layout
import rows_for_diff
import split_rows

ENGINE = '''#!/usr/bin/env bash
set -u
REPO_ROOT="$PWD"
par() { printf '%s|%s|%s\\n' "$phase" "$1" "$3"; count=$((count + 1)); }
phase=early
count=0
par "first" emit "$1"
if [ "$2" = yes ]; then
    for isa in rv arm; do
        par "loop $isa" emit "two
lines $isa"
    done
fi
phase=late
par "last" emit "$count"
echo "done $count"
ci_row_begin() { [ "$sample" = keep ]; }
ci_row_end() { :; }
for sample in skip keep; do
    ci_row_begin "legacy $sample" || { ci_row_end; continue; }
    : kernel/a.rs
    echo "$sample"
    ci_row_end
done
scope=outer
ci_row() { echo "$1 $scope"; }
scope=inner \\
    ci_row "scoped" observe "kernel/a.rs"
ci_row "after scope" observe "kernel/a.rs"
'''
MANIFEST = """first	n1	kernel/a.rs
loop rv	n2	kernel/b.rs
loop arm	n2	kernel/b.rs
last	n2	kernel/a.rs
"""


class GateCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.main = self.root / row_layout.MAIN
        self.main.parent.mkdir(parents=True)
        self.main.write_text(ENGINE)
        self.legacy = self.main.with_name("gate_rows.tsv")
        self.legacy.write_text(MANIFEST)
        (self.root / "MAINTAINERS.tsv").write_text("kernel/a.rs\talpha\nkernel/b.rs\tbeta\n")
        self.parts = self.root / row_layout.ROWS
        self.before = self.run_gate()
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(split_rows.split(self.root), 0)

    def run_gate(self):
        return [subprocess.check_output(["bash", self.main, "first arg", take], cwd=self.root,
                                        env=dict(os.environ, CI_GATE_SRC=str(self.main.parent)))
                for take in ("yes", "no")]

    def snapshot(self):
        return {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in self.root.rglob("*") if p.is_file()}

    def assert_rejected(self, reason):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            try:
                status = gate_rows.check_areas(self.root)
            except ValueError as error:
                print(error)
                status = 1
        self.assertNotEqual(status, 0)
        self.assertIn(reason, output.getvalue())


class SplitRows(GateCase):
    def test_execution_order_scope_and_noop(self):
        self.assertEqual(self.run_gate(), self.before)
        self.assertEqual(gate_rows.azos_tools.gate_text(self.root), ENGINE)
        src = self.parts / "beta.sh"
        virtual = next(r["line"] for r in gate_rows.rows(ENGINE) if r["key"] == "loop rv")
        physical = next(i for i, l in enumerate(src.read_text().splitlines(), 1) if 'par "loop' in l)
        self.assertEqual(gate_rows.azos_tools.gate_locate(virtual, self.root),
                         (str(src.relative_to(self.root)), physical))
        before = self.snapshot()
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(split_rows.split(self.root), 0)
        self.assertEqual(self.snapshot(), before)

    def test_diff_uses_physical_line_of_area(self):
        src = self.parts / "beta.sh"
        physical = next(i for i, l in enumerate(src.read_text().splitlines(), 1) if 'par "loop' in l)
        virtual = next(r["line"] for r in gate_rows.rows(ENGINE) if r["key"] == "loop rv")
        diff = f"+++ b/{row_layout.ROWS}/beta.sh\n@@ -3 +{physical} @@\n"
        with patch.object(gate_rows.azos_tools, "ROOT", str(self.root)), patch.object(
                rows_for_diff, "git", side_effect=[diff, ""]):
            self.assertEqual(rows_for_diff.gate_lines("base"), {virtual})

    def test_serial_row_in_wrong_file(self):
        src, dst = (self.parts / p for p in ("alpha.sh", "beta.sh"))
        start = src.read_text().index("gate_rows_legacy_sample()")
        dst.write_text(dst.read_text() + src.read_text()[start:])
        src.write_text(src.read_text()[:start])
        self.assert_rejected("legacy $sample")

    def test_normal_check_rejects_misplaced_row(self):
        src, dst = (self.parts / p for p in ("beta.tsv", "alpha.tsv"))
        dst.write_text(dst.read_text() + src.read_text())
        src.write_text("")
        check = gate_rows.check_areas
        with patch.multiple(gate_rows, check_manifest=lambda: 0, check_needs=lambda: 0,
                            check_robot_rows=lambda: 0, check_labels=lambda: 0, check_deps=lambda: 0,
                            check_areas=lambda: check(self.root)), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(gate_rows.main(["--check"]), 1)

    def test_write_restores_shards_and_preserves_fields(self):
        src, dst = (self.parts / p for p in ("beta.tsv", "alpha.tsv"))
        old = gate_rows.read_manifest(self.root)
        dst.write_text(dst.read_text() + src.read_text())
        src.write_text("")
        with patch.object(gate_rows.azos_tools, "ROOT", str(self.root)), patch.multiple(
                gate_rows, ROOT=str(self.root), read_manifest=lambda: old, required_deps=lambda r: {}):
            self.assertEqual(gate_rows.write_manifest(), len(old))
        self.assertEqual(gate_rows.read_manifest(self.root), old)
        self.assertEqual(gate_rows.check_areas(self.root), 0)

    def test_unpaired_table(self):
        (self.parts / "extra.tsv").touch()
        self.assert_rejected("matching .sh and .tsv")

    def test_invalid_area(self):
        with self.assertRaisesRegex(ValueError, "invalid area name"):
            row_layout.source("../alpha")

    def test_merge_and_repeat_with_independent_edit(self):
        base, impl, dest = (self.root / p for p in ("base", "impl", "dest"))
        for path in (base, impl, dest):
            path.mkdir()
        (base / "reader").write_text("reader\n" + "middle\n" * 10 + "engine\n")
        original = (base / "reader").read_text()
        (impl / "reader").write_text(original.replace("reader", "new reader"))
        (dest / "reader").write_text(original.replace("engine", "fast engine"))
        with patch.object(gate_rows, "ROOT", str(impl)), patch.object(split_rows, "ADAPTERS", ("reader",)), \
                patch.object(split_rows, "NEW_FILES", ()):
            split_rows.install(dest, base)
            before = self.snapshot()
            split_rows.install(dest, base)
            self.assertEqual(before, self.snapshot())
            self.assertEqual((dest / "reader").read_text(),
                             original.replace("reader", "new reader").replace("engine", "fast engine"))
            (dest / "reader").write_text(original.replace("reader", "conflicting reader"))
            before = self.snapshot()
            with self.assertRaisesRegex(ValueError, "could not merge adapter"):
                split_rows.install(dest, base)
            self.assertEqual(before, self.snapshot())

    def test_wrong_tsv_then_both_files_wrong(self):
        src, dst = (self.parts / p for p in ("beta.tsv", "alpha.tsv"))
        dst.write_text(dst.read_text() + src.read_text())
        src.write_text("")
        self.assert_rejected("belongs in rows/beta")
        src, dst = (self.parts / p for p in ("beta.sh", "alpha.sh"))
        dst.write_text(dst.read_text() + src.read_text())
        src.write_text("")
        self.assert_rejected("belongs in rows/beta")

    def move_loop_to_alpha(self, deps):
        """The `loop` rows in alpha.sh, their manifest lines still in beta.tsv."""
        src, dst = (self.parts / p for p in ("beta.sh", "alpha.sh"))
        dst.write_text(dst.read_text() + src.read_text())
        src.write_text("")
        table = self.parts / "beta.tsv"
        table.write_text(table.read_text().replace("kernel/b.rs", deps))

    def write_tables(self):
        old = gate_rows.read_manifest(self.root)
        with patch.object(gate_rows.azos_tools, "ROOT", str(self.root)), patch.multiple(
                gate_rows, ROOT=str(self.root), required_deps=lambda r: {}, read_manifest=lambda: old):
            gate_rows.write_manifest()

    def test_row_stays_with_an_owner(self):
        self.move_loop_to_alpha("kernel/b.rs kernel/a.rs")
        self.assert_rejected("belongs in rows/alpha")
        self.write_tables()
        self.assertIn("loop rv", (self.parts / "alpha.tsv").read_text())
        self.assertEqual(gate_rows.check_areas(self.root), 0)

    def test_other_tree_read_first(self):
        gate_rows.locate(1)
        self.move_loop_to_alpha("kernel/b.rs kernel/a.rs")
        self.write_tables()
        self.assertEqual(gate_rows.check_areas(self.root), 0)

    def test_row_leaves_a_non_owner(self):
        self.move_loop_to_alpha("kernel/b.rs")
        self.write_tables()
        self.assert_rejected("belongs in rows/beta")

    def test_mutant_row_follows_the_file_it_breaks(self):
        table = self.root / "tools/test/mutants.tsv"
        table.parent.mkdir(parents=True)
        table.write_text("broken\tkernel/b.rs\tx\ty\tsome-tests\ta_test\t-\n")
        row = {"line": 1, "key": "m", "fn": "mutant_row", "args": ["m", "broken"], "body": ""}
        manifest = {"m": ("n1", "kernel/a.rs")}
        self.assertEqual(row_layout.row_areas(self.root, [row], manifest), {1: "beta"})
        self.assertEqual(row_layout.row_areas(self.root, [row], manifest, {1: "alpha"}), {1: "alpha"})

    def test_source_order(self):
        a, b = map(row_layout.source, ("alpha", "beta"))
        self.main.write_text(self.main.read_text().replace(a + b, b + a))
        self.assert_rejected("source every")

    def test_wrong_execution_order_changes_runtime(self):
        text = self.main.read_text()
        text = text.replace("gate_rows_first ", "gate_rows_swap ")
        text = text.replace("gate_rows_last ", "gate_rows_first ").replace("gate_rows_swap ", "gate_rows_last ")
        self.main.write_text(text)
        self.assertNotEqual(self.run_gate(), self.before)

    def test_row_moved_into_engine(self):
        shell = self.parts / "alpha.sh"
        line = 'par "first" emit "$1"\n'
        shell.write_text(shell.read_text().replace(line, ":\n"))
        self.main.write_text(self.main.read_text().replace('gate_rows_first "$@"\n', line + 'gate_rows_first "$@"\n'))
        self.assert_rejected("belongs in rows/alpha")

    def test_skip_row_is_not_a_row(self):
        text = ('skip_row() {\n    :\n}\nhost_row() {\n    : kernel/a.rs\n}\n'
                'skip_row "env: off"\nhost_row "x"\n')
        sites = [label for _, _, _, label, _ in row_layout.direct_sites(self.root, text, [])]
        self.assertEqual(sites, ["host_row"])

    def test_duplicate_key(self):
        path = self.parts / "alpha.tsv"
        path.write_text(path.read_text() + MANIFEST.splitlines(keepends=True)[0])
        self.assert_rejected("duplicate manifest key")

    def test_missing_source(self):
        self.main.write_text(self.main.read_text().replace(row_layout.source("alpha"), ""))
        self.assert_rejected("source every")

    def test_orphan_section(self):
        self.main.write_text(self.main.read_text().replace('gate_rows_first "$@"\n', ""))
        self.assert_rejected("uncalled gate row section")

    def test_missing_batch(self):
        self.main.write_text(self.main.read_text().replace('gate_rows_first "$@"', 'gate_rows_typo "$@"'))
        self.assert_rejected("missing or repeated section")



if __name__ == "__main__":
    unittest.main()
