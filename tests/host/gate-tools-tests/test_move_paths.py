# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Host canaries for tools/build/move_paths.py: what a move rewrites, and what its checks refuse."""

import io
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT / "tools" / part) for part in ("lint", "build")]
import area_tables
import maintainers_lint
import move_paths

OLD_REV, NEW_REV = "2ac5e13337", "144fb696ca"

FILES = {
    "MAINTAINERS.tsv": "**\tbuild-gate\nkernel/**\tkern\ncrates/core/arch/**\tarch\ncrates/old/**\toldarea\n"
                       "docs/**\tdoc\n",
    "kernel/src/boot/q.rs": "pub fn q() {}\n",
    "kernel/src/boot/q.rs.bak": "stale\n",
    "kernel/src/main.rs": '#[path = "boot/q.rs"]\nmod q;\ninclude!("boot/q.rs");\n',
    "crates/old/Cargo.toml": '[package]\nname = "old"\n[dependencies]\nfoo = { path = "../foo" }\n',
    "crates/old/src/lib.rs": '#[path = "../../foo/src/f.rs"]\nmod f;\ninclude_str!("../data.txt");\n',
    "crates/old/data.txt": "data\n",
    "crates/foo/Cargo.toml": '[package]\nname = "foo"\n',
    "crates/foo/src/f.rs": "pub fn f() {}\n",
    "crates/user/Cargo.toml": '[dependencies]\nold = { path = "../old" }\nq = { path = "../../kernel/src/boot" }\n',
    "Cargo.toml": '[workspace]\nmembers = ["crates/old", "crates/foo", "crates/user"]\n',
    "config/Kconfig": 'source "crates/old/Kconfig.old"\n',
    "crates/old/Kconfig.old": "config OLD\n\tbool\n",
    "tools/gate/rows/x.tsv": "row one\tn1\tkernel/src/boot/q.rs crates/old/** other/**\nrow two\tn1\tkernel/src/boot/q.rs.bak\n",
    "tools/gate/rows/x.sh": "ls crates/old/src\n$(ROOT)/kernel/src/boot/q.rs\nxkernel/src/boot/q.rs\n",
    "tools/lint/areas/kern/unsafe_debt.tsv": "# h\nkernel/src/boot/q.rs\t2100\n",
    "tools/lint/areas/arch/unsafe_debt.tsv": "# h\ncrates/core/arch/src/big.rs\t2200\n",
    "tools/lint/areas/build-gate/services.tsv": "path\tkernel/src/boot/q.rs\tarch\nroot\tkernel/src/main.rs\tboot\n",
    "docs/a.md": "See `kernel/src/boot/q.rs` and crates/old/src/lib.rs.\n",
    "crates/core/arch/src/big.rs": "x\n",
}
MOVES = "kernel/src/boot/q.rs\tcrates/core/arch/src/q.rs\ncrates/old/\tcrates/core/newcrate/\n"


def git(root, *args):
    return subprocess.run(["git", "-C", str(root), "-c", "commit.gpgsign=false", "-c", "user.name=t",
                           "-c", "user.email=t@localhost"] + list(args), capture_output=True, text=True, check=True).stdout


class Case(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "repo"
        self.root.mkdir()
        git(self.root, "init", "-q")
        for rel, text in FILES.items():
            self.put(rel, text)
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "base")
        self.moves_file = Path(temp.name) / "MOVES.tsv"
        self.moves_file.write_text(MOVES)

    def put(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def read(self, rel):
        return (self.root / rel).read_text()

    def plan(self, moves=MOVES, validate=True):
        self.moves_file.write_text(moves)
        return move_paths.Plan(move_paths.read_moves(self.moves_file), move_paths.tracked_files(self.root), validate)

    def apply(self, moves=MOVES, **kw):
        out = io.StringIO()
        with redirect_stdout(out):
            left = move_paths.apply(self.root, self.plan(moves), regen=False, out=lambda *a: print(*a), **kw)
        return left, out.getvalue()


class Rewrite(Case):
    def test_every_kind_of_reference_follows_the_move(self):
        left, out = self.apply()
        self.assertEqual(left, 0, out)
        self.assertTrue((self.root / "crates/core/arch/src/q.rs").is_file())
        self.assertFalse((self.root / "kernel/src/boot/q.rs").exists())
        self.assertTrue((self.root / "crates/core/newcrate/src/lib.rs").is_file())
        self.assertIn('source "crates/core/newcrate/Kconfig.old"', self.read("config/Kconfig"))
        self.assertIn('members = ["crates/core/newcrate", "crates/foo"', self.read("Cargo.toml"))
        self.assertIn("crates/core/arch/src/q.rs crates/core/newcrate/** other/**", self.read("tools/gate/rows/x.tsv"))
        self.assertIn("path\tcrates/core/arch/src/q.rs\tarch", self.read("tools/lint/areas/build-gate/services.tsv"))
        self.assertIn("`crates/core/arch/src/q.rs` and crates/core/newcrate/src/lib.rs", self.read("docs/a.md"))
        self.assertIn("ls crates/core/newcrate/src\n$(ROOT)/crates/core/arch/src/q.rs\n", self.read("tools/gate/rows/x.sh"))

    def test_a_path_is_a_token(self):
        self.apply()
        self.assertIn("row two\tn1\tkernel/src/boot/q.rs.bak", self.read("tools/gate/rows/x.tsv"))
        self.assertIn("xkernel/src/boot/q.rs", self.read("tools/gate/rows/x.sh"))

    def test_relative_references_are_recomputed_from_the_new_place(self):
        self.apply()
        self.assertIn('foo = { path = "../../foo" }', self.read("crates/core/newcrate/Cargo.toml"))
        lib = self.read("crates/core/newcrate/src/lib.rs")
        self.assertIn('#[path = "../../../foo/src/f.rs"]', lib)
        self.assertIn('include_str!("../data.txt")', lib)
        self.assertIn('old = { path = "../core/newcrate" }', self.read("crates/user/Cargo.toml"))
        main = self.read("kernel/src/main.rs")
        self.assertIn('#[path = "../../crates/core/arch/src/q.rs"]', main)
        self.assertIn('include!("../../crates/core/arch/src/q.rs");', main)

    def test_every_other_path_stays_put(self):
        before = {p: self.read(p) for p in ("crates/foo/Cargo.toml", "crates/foo/src/f.rs", "kernel/src/boot/q.rs.bak")}
        self.apply()
        self.assertEqual({p: self.read(p) for p in before}, before)

    def test_moves_that_cannot_be_applied_are_refused(self):
        for moves, why in (("kernel/src/none.rs\tx/y.rs\n", "no tracked file"),
                           ("kernel/src/boot/q.rs\tcrates/foo/src/f.rs\n", "already exists"),
                           ("kernel/src/boot/q.rs\tz/a.rs\ncrates/old/data.txt\tz/a.rs\n", "both move to")):
            with self.assertRaisesRegex(ValueError, why):
                self.plan(moves)

    def test_a_malformed_moves_line_is_refused(self):
        self.moves_file.write_text("onlyone\n")
        with self.assertRaisesRegex(ValueError, "SOURCE<TAB>DESTINATION"):
            move_paths.read_moves(self.moves_file)


class Writers(Case):
    def test_the_generators_that_have_a_writer_run_after_the_move(self):
        self.put("tools/gate/gen_driver.py", "import sys, pathlib\npathlib.Path('generated.txt').write_text(' '.join(sys.argv[1:]))\n")
        git(self.root, "add", "-A")
        out = io.StringIO()
        with redirect_stdout(out):
            move_paths.apply(self.root, self.plan(), regen=True, out=print)
        self.assertEqual(self.read("generated.txt"), "--write")
        self.assertIn("tools/gate/gen_driver.py --write: ok", out.getvalue())


class Owners(Case):
    def owner(self, rel):
        rules = maintainers_lint.read_table(self.root / maintainers_lint.TABLE)
        return maintainers_lint.judge([rel], rules)[2][rel]

    def test_a_moved_file_keeps_its_owner(self):
        self.apply()
        self.assertEqual(self.owner("crates/core/arch/src/q.rs"), "kern")
        self.assertEqual(self.owner("crates/core/newcrate/src/lib.rs"), "oldarea")
        self.assertEqual(self.owner("crates/core/newcrate/Cargo.toml"), "oldarea")

    def test_a_third_column_gives_the_file_to_the_new_area(self):
        self.apply("kernel/src/boot/q.rs\tcrates/core/arch/src/q.rs\tarch\n")
        self.assertEqual(self.owner("crates/core/arch/src/q.rs"), "arch")

    def test_the_table_stays_valid(self):
        self.apply()
        files = move_paths.tracked_files(self.root)
        rules = maintainers_lint.read_table(self.root / maintainers_lint.TABLE)
        missing, ambiguous, _, _ = maintainers_lint.judge(files, rules)
        self.assertFalse(missing or ambiguous)

    def test_a_sharded_table_gets_the_row_in_the_shard_of_the_owner(self):
        flat = self.root / "MAINTAINERS.tsv"
        shards = self.root / "MAINTAINERS.d"
        shards.mkdir()
        for line in flat.read_text().splitlines():
            glob, area = line.split("\t")
            with open(shards / (area + ".tsv"), "a") as fh:
                fh.write(line + "\n")
        flat.unlink()
        git(self.root, "add", "-A")
        self.apply()
        self.assertIn("crates/core/arch/src/q.rs\tkern", (shards / "kern.tsv").read_text())
        self.assertNotIn("q.rs", (shards / "arch.tsv").read_text())

    def test_a_baseline_row_goes_to_the_shard_of_the_new_owner(self):
        self.apply("kernel/src/boot/q.rs\tcrates/core/arch/src/q.rs\tarch\n")
        kern = area_tables.AREAS
        self.assertFalse((self.root / kern / "kern/unsafe_debt.tsv").exists())
        self.assertIn("crates/core/arch/src/q.rs\t2100", (self.root / kern / "arch/unsafe_debt.tsv").read_text())

    def test_a_baseline_row_stays_when_the_owner_does(self):
        self.apply()
        self.assertIn("crates/core/arch/src/q.rs\t2100", (self.root / area_tables.AREAS / "kern/unsafe_debt.tsv").read_text())


class Checks(Case):
    def check(self, moves=MOVES, **kw):
        out = io.StringIO()
        plan = self.plan(moves, validate=False)
        with redirect_stdout(out):
            bad = move_paths.check(self.root, plan, out=print, **kw)
        return bad, out.getvalue()

    def test_a_clean_move_passes_and_a_stale_name_fails(self):
        self.apply()
        self.assertEqual(self.check(against="HEAD")[0], 0)
        self.put("docs/a.md", "see kernel/src/boot/q.rs\n")
        bad, out = self.check()
        self.assertEqual(bad, 1)
        self.assertIn("docs/a.md:1", out)

    def test_a_key_that_names_no_file_fails(self):
        self.apply()
        self.put("tools/lint/areas/kern/unsafe_debt.tsv", "# h\nkernel/src/gone.rs\t2100\n")
        bad, out = self.check()
        self.assertGreaterEqual(bad, 1)
        self.assertIn("names no tracked file", out)

    def test_a_changed_counter_fails_against_the_old_revision(self):
        self.apply()
        git(self.root, "add", "-A")
        self.put("tools/lint/areas/kern/unsafe_debt.tsv", "# h\ncrates/core/arch/src/q.rs\t2101\n")
        bad, out = self.check(against="HEAD")
        self.assertEqual(bad, 1)
        self.assertIn("unsafe_debt.tsv differs", out)

    def test_a_lost_row_fails_against_the_old_revision(self):
        self.apply()
        self.put("tools/lint/areas/kern/unsafe_debt.tsv", "# h\n")
        self.assertEqual(self.check(against="HEAD")[0], 1)


class Merge(Case):
    def test_rows_that_land_on_one_key_sum_their_counters(self):
        text, changed = move_paths.merge_collisions("# h\na.rs\t3\nb.rs\t4\na.rs\t5\nc.rs\t1\nc.rs\t1\n")
        self.assertTrue(changed)
        self.assertEqual(text, "# h\na.rs\t8\nb.rs\t4\nc.rs\t2\n")

    def test_the_flag_merges_the_rows_a_move_makes_equal(self):
        self.put("tools/gate/rows/m.tsv", "kernel/src/boot/q.rs\t3\ncrates/core/arch/src/q.rs\t4\n")
        git(self.root, "add", "-A")
        self.apply("kernel/src/boot/q.rs\tcrates/core/arch/src/q.rs\n", merge_counters=True)
        self.assertEqual(self.read("tools/gate/rows/m.tsv"), "crates/core/arch/src/q.rs\t7\n")


class Replay(Case):
    def test_a_branch_cut_before_the_move_is_replayed_on_the_moved_tree(self):
        base = git(self.root, "rev-parse", "HEAD").strip()
        git(self.root, "switch", "-q", "-c", "work")
        self.put("tools/gate/rows/x.tsv", self.read("tools/gate/rows/x.tsv") + "row three\tn1\tkernel/src/boot/q.rs\n")
        self.put("kernel/src/boot/q.rs", "pub fn q() { /* edited */ }\n")
        git(self.root, "commit", "-q", "-am", "work edits")
        git(self.root, "switch", "-q", "-c", "moved", base)
        self.apply()
        git(self.root, "commit", "-q", "-m", "move")
        out = io.StringIO()
        with redirect_stdout(out):
            commit = move_paths.replay(self.root, move_paths.read_moves(self.moves_file), "work", base, "moved",
                                       out=print)
        self.assertEqual(commit, out.getvalue().strip())
        rows = git(self.root, "show", "%s:tools/gate/rows/x.tsv" % commit)
        self.assertIn("row three\tn1\tcrates/core/arch/src/q.rs", rows)
        self.assertIn("edited", git(self.root, "show", "%s:crates/core/arch/src/q.rs" % commit))
        self.assertEqual(git(self.root, "worktree", "list").count("\n"), 1)

    def test_a_conflicting_edit_is_listed_not_hidden(self):
        base = git(self.root, "rev-parse", "HEAD").strip()
        git(self.root, "switch", "-q", "-c", "work")
        self.put("docs/a.md", "branch text\n")
        git(self.root, "commit", "-q", "-am", "work edits")
        git(self.root, "switch", "-q", "-c", "moved", base)
        self.apply()
        self.put("docs/a.md", "moved text\n")
        git(self.root, "commit", "-q", "-am", "move")
        out = io.StringIO()
        with redirect_stdout(out):
            commit = move_paths.replay(self.root, move_paths.read_moves(self.moves_file), "work", base, "moved",
                                       out=print)
        self.assertIsNone(commit)
        self.assertIn("conflict: docs/a.md", out.getvalue())


class Outside(Case):
    def test_documents_outside_the_tree_are_rewritten(self):
        doc = self.root.parent / "brief.md"
        doc.write_text("footprint: kernel/src/boot/q.rs, crates/old/**\n")
        out = io.StringIO()
        with redirect_stdout(out):
            move_paths.rewrite_docs(self.plan(), [doc], out=print)
        self.assertEqual(doc.read_text(), "footprint: crates/core/arch/src/q.rs, crates/core/newcrate/**\n")
        self.assertIn("1 of 1 files rewritten", out.getvalue())


class Command(Case):
    def test_the_command_applies_checks_and_fails_on_a_stale_name(self):
        base = ["--root", str(self.root)]
        self.assertEqual(move_paths.main([str(self.moves_file), "--apply", "--no-regen"] + base), 0)
        git(self.root, "commit", "-q", "-m", "moved")
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(move_paths.main([str(self.moves_file), "--check", "--against", "HEAD~1"] + base), 0)
        self.assertIn("check ok", out.getvalue())
        self.put("docs/a.md", "kernel/src/boot/q.rs\n")
        with redirect_stdout(io.StringIO()):
            self.assertEqual(move_paths.main([str(self.moves_file), "--check"] + base), 1)


class Oracle(unittest.TestCase):
    def test_the_tool_misses_none_of_the_references_the_integration_fixed_by_hand(self):
        for rev in (OLD_REV, NEW_REV):
            if subprocess.run(["git", "-C", str(ROOT), "cat-file", "-e", rev], capture_output=True).returncode:
                self.skipTest("history before the L0 integration is not in this clone (%s)" % rev)
        out = io.StringIO()
        with redirect_stdout(out):
            equal, tool_more, missed = move_paths.oracle(ROOT, OLD_REV, NEW_REV, out=print)
        self.assertGreater(equal, 300, out.getvalue())
        self.assertEqual({(t, k) for t, k, *_ in missed},
                         {("Documentation/security.md", "tools/sign/companion_pin_provision.py"),
                          ("MAINTAINERS.tsv", "kernel/src/tasks/Kconfig.tasks"),
                          ("crates/core/pkg/Kconfig.packages", "crates/core/ota/src/pkg_apply.rs"),
                          ("tools/gate/gate_rows.py", "crates/domains/robot/Kconfig.robot"),
                          ("tools/lint/areas/ota-pkg/compile_time_hooks.tsv", "crates/core/ota/src/pkg_apply.rs")},
                         out.getvalue())


if __name__ == "__main__":
    unittest.main()
