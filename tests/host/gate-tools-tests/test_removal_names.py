#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""tools/dev/removal_names.py: the names it reads from a file, what counts as lost, and what a removal in a small
repository of its own makes red."""
import contextlib
import io
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools/dev"))
import removal_names as rn  # noqa: E402

BEFORE = {
    "crates/gone/src/lib.rs": "pub fn drive() {}\npub fn shared() {}\n",
    "crates/kept/src/lib.rs": "pub const fn kept() {}\n#[test]\nfn holds() {}\n",
    "crates/kept/src/limit.rs": "const MAX: usize = azos_limits::GONE_MAX;\n",
    "tools/gate/rows/a.tsv": "# Rows\ngone: it runs\tn1\tcrates/**\nkept: it runs\tn1\tcrates/**\n",
    "config/Kconfig": "config GONE_MAX\n\tint\nconfig KEPT\n\tbool\n",
}
CLEAN = {
    "crates/kept/src/lib.rs": "pub const fn kept() {}\npub fn shared() {}\n#[test]\nfn holds() {}\n",
    "crates/kept/src/limit.rs": "// azos_limits::GONE_MAX was the bound.\nconst MAX: usize = 4;\n",
    "tools/gate/rows/a.tsv": "kept: it runs\tn1\tcrates/**\n",
    "config/Kconfig": "config KEPT\n\tbool\n",
}
MEANT = ["--meant", "crates/gone/*", "--meant", "tools/gate/rows/*", "--meant", "config/*"]


def removal(after, *args):
    """(exit code, output) of the tool on a repository that goes from BEFORE to `after`."""
    with tempfile.TemporaryDirectory() as d:
        def git(*words):
            subprocess.run(["git", "-C", d, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false",
                            "-c", "core.hooksPath=/dev/null", *words], check=True, capture_output=True)
        git("init", "-q")
        for state in (BEFORE, after):
            for old in [p for p in Path(d).rglob("*") if p.is_file() and ".git" not in p.relative_to(d).parts]:
                old.unlink()
            for rel, text in state.items():
                path = Path(d) / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
            git("add", "-A")
            git("commit", "-q", "--allow-empty", "-m", "state")
        said = io.StringIO()
        with contextlib.redirect_stdout(said), contextlib.redirect_stderr(said):
            code = rn.main([*args, "HEAD^", "HEAD"], root=d)
        return code, said.getvalue()


class Names(unittest.TestCase):
    def test_each_kind_of_file_gives_its_names(self):
        rust = ("pub(crate) unsafe extern \"C\" fn entry() {}\n// fn in_a_comment() {}\n#[test]\n#[should_panic]\nfn a_test() {}\n"
                "azos_ktest::ktest! {\n    fn in_the_kernel() { Ok(()) }\n}\n")
        self.assertEqual(sorted(rn.names("a.rs", rust)), [("function", "entry"), ("test", "a_test"), ("test", "in_the_kernel")])
        self.assertEqual(sorted(rn.names("a.py", "def f():\n    pass\nclass T:\n    def test_g(self):\n        pass\n")),
                         [("function", "f"), ("test", "test_g")])
        for path in ("a.sh", "tools/gate/ci/ci_check.sh.in"):
            self.assertEqual(sorted(rn.names(path, "a_row() { :; }\n# b_row() { :; }\n")), [("function", "a_row")])
        self.assertEqual(sorted(rn.names("config/Kconfig.x", "config A\n\tbool\nmenuconfig B\n")), [("option", "A"), ("option", "B")])

    def test_a_name_that_moved_is_not_lost(self):
        self.assertEqual(rn.lost({"a.rs": "fn x() {}\nfn y() {}\n"}, {"b.rs": "fn x() {}\n"}), [("a.rs", ("function", "y"), 1)])

    def test_two_of_a_name_and_one_moved_leave_one_lost(self):
        self.assertEqual(rn.lost({"a.rs": "fn new() {}\n", "b.rs": "fn new() {}\n"}, {"b.rs": "", "c.rs": "fn new() {}\n"}),
                         [("b.rs", ("function", "new"), 1)])


class Removal(unittest.TestCase):
    def test_a_removal_that_takes_only_what_it_means_is_green(self):
        code, said = removal(CLEAN, *MEANT)
        self.assertEqual(code, 0, said)
        self.assertEqual(said.splitlines(), ["lost\tfunction\tdrive\tcrates/gone/src/lib.rs", "lost\trow\tgone: it runs\ttools/gate/rows/a.tsv",
                                             "lost\toption\tGONE_MAX\tconfig/Kconfig",
                                             "removal: 1 functions, 0 tests, 1 rows, 1 options lost, 0 red"])

    def test_a_test_lost_from_a_kept_crate_is_red(self):
        code, said = removal({**CLEAN, "crates/kept/src/lib.rs": "pub const fn kept() {}\npub fn shared() {}\n"}, *MEANT)
        self.assertEqual(code, 1)
        self.assertIn("RED\ttest\tholds\tcrates/kept/src/lib.rs\tnot a path the removal is about", said)

    def test_an_option_still_asked_for_is_red(self):
        code, said = removal({**CLEAN, "crates/kept/src/limit.rs": BEFORE["crates/kept/src/limit.rs"]})
        self.assertEqual(code, 1)
        self.assertIn("RED\toption\tGONE_MAX\tconfig/Kconfig\tstill asked for in crates/kept/src/limit.rs", said)

    def test_a_range_that_changes_nothing_is_no_answer(self):
        code, said = removal(BEFORE)
        self.assertEqual(code, 2)
        self.assertIn("changes no file with names", said)


if __name__ == "__main__":
    unittest.main()
