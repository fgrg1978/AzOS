#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Host tests that return early (tools/test/host_skips.py) and what a mutant's verdict makes of them (tools/test/mutate.py).
Run: python3 tests/host/gate-tools-tests/test_early_returns.py"""
from pathlib import Path
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools/test"))
import host_skips  # noqa: E402
import mutate  # noqa: E402

SOURCE = '''
#[test]
fn told() {
    host_needs!(azos_limits::A && !azos_limits::B, "CONFIG_A=y+CONFIG_B=n");
    check();
}
#[test]
fn by_option() {
    if !azos_limits::ASYNC { return; }
}
#[test]
fn by_constant() {
    if FAR == 0 {
        eprintln!("NOT RUN: no far chunk");
        return;
    }
}
#[test]
fn by_a_call() {
    if skipped() {
        return;
    }
}
#[test]
fn by_a_row() {
    let Some(row) = row else { return };
}
#[test]
fn of_a_loop() {
    for x in xs {
        if x == LAST { return; }
    }
    let f = || { if A { return; } };
}
// if !azos_limits::A { return; }
fn helper() {
    if !azos_limits::A { return; }
}
'''


def output(test="t", said="", result="ok"):
    return f"test m::{test} ... {result}\n\nsuccesses:\n\n---- m::{test} stdout ----\n{said}\n\nsuccesses:\n    m::{test}\n\ntest result: ok.\n"


class Scan(unittest.TestCase):
    def test_a_told_return_and_the_bare_ones(self):
        needs, bare = host_skips.scan(SOURCE)
        self.assertEqual(needs, [("told", {"CONFIG_A=y", "CONFIG_B=n"})])
        self.assertEqual([t for _, t, _ in bare], ["by_option", "by_constant", "by_a_call", "by_a_row"])

    def test_a_suite_reads_what_it_takes_in_but_not_its_shims(self):
        with tempfile.TemporaryDirectory() as d:
            for rel, text in (("tests/host/s/src/lib.rs", '#[cfg(test)]\n#[path = "../../../../crates/x/src/v.rs"]\nmod v;\n'),
                              ("crates/x/src/v.rs", "#[cfg(test)]\nmod tests;\n"), ("crates/x/src/v/tests.rs", SOURCE),
                              ("tests/host/s/shims/y/src/lib.rs", SOURCE), ("crates/x/src/other.rs", SOURCE)):
                p = Path(d, rel)
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(text)
            needs, bare = host_skips.sites(d)
        self.assertEqual(needs, [("s", "crates::x::src::v::tests", "told", {"CONFIG_A=y", "CONFIG_B=n"})])
        self.assertEqual({file for file, *_ in bare}, {"crates/x/src/v/tests.rs"})

    def test_a_module_path_is_what_a_filter_reads(self):
        for rel, path in (("tests/host/s/src/m.rs", "m"), ("tests/host/s/src/lib.rs", ""), ("tests/host/s/tests/n.rs", "tests::n"),
                          ("crates/x/src/v/mod.rs", "crates::x::src::v")):
            self.assertEqual(host_skips.module(rel, "s"), path)

    def test_an_option_not_set_is_n(self):
        cell = host_skips.Cell(["CONFIG_A=y"])
        self.assertEqual(cell.lacks({"CONFIG_A=y", "CONFIG_B=n"}), set())
        self.assertEqual(cell.lacks({"CONFIG_A=n", "CONFIG_B=y"}), {"CONFIG_A=n", "CONFIG_B=y"})
        self.assertEqual(cell.lacks({"CONFIG_A=n"}, ["CONFIG_A=n"]), set())


class Rows(unittest.TestCase):
    def test_what_each_row_sets_and_runs(self):
        a, b = "CONFIG_A", "CONFIG_B"
        for fn, args, runs in (("opt_host_row", ["l", "s", f"{a}=y+{b}=n", "m:: t"], ("s", {f"{a}=y", f"{b}=n"}, ["m::", "t"])),
                               ("preset_host_row", ["l", "s", "p", f"# {b} is not set", "t"], ("s", {f"{b}=n"}, ["t"])),
                               ("zpool_host_row", ["l", "t", "u"], ("syscall-tests", {"CONFIG_MM_RECLAIM_COMPRESS=y"}, ["t", "u"])),
                               ("lazy_host_row", ["l", "n", "m"], ("topology-tests", {"CONFIG_LAZY_START=n"}, ["m"])),
                               ("lazy_host_row", ["l", "y", "m", "s"], ("s", {"CONFIG_LAZY_START=y"}, ["m"])),
                               ("suspend_host_row", ["l", "y", "s", "m"], ("s", {"CONFIG_SUSPEND_FREEZER=y"}, ["m"])),
                               ("opt_host_row", ["l", "s", f"{a}=y", "$filt"], None), ("opt_host_row", ["l", "s"], None),
                               ("host_canary_row", ["l", "s", "f", "t"], None)):
            self.assertEqual(host_skips.row_runs(fn, args), runs, (fn, args))

    def test_a_skip_no_row_runs_is_told(self):
        base, need = host_skips.Cell(["CONFIG_C=y"]), frozenset(["CONFIG_A=y"])
        site = ("s", "m", "t", need)
        for runs, left in (([("s", {"CONFIG_A=y"}, ["x", "m::t"])], []), ([("s", {"CONFIG_A=y"}, ["m::u"])], [site]),
                           ([("r", {"CONFIG_A=y"}, ["t"])], [site]), ([("s", {"CONFIG_A=n"}, ["t"])], [site])):
            self.assertEqual(host_skips.unrun([site], runs, base), left)
        self.assertEqual(host_skips.unrun([("s", "m", "t", frozenset(["CONFIG_C=y"]))], [], base), [])
        both, sets = ("s", "m", "t", need | {"CONFIG_C=y"}), {"CONFIG_A=y"}
        self.assertEqual(host_skips.unrun([both], [("s", sets, ["t"])], base), [])
        self.assertEqual(host_skips.unrun([both], [("s", sets | {"CONFIG_C=n"}, ["t"])], base), [both])


class Verdicts(unittest.TestCase):
    def test_a_test_that_says_it_did_not_run_is_an_error(self):
        for said in ("NOT RUN: X is off", "a line before\nNOT RUN: X is off"):
            for judge in (mutate.judge, mutate.judge_unmutated):
                ok, line = judge(output(said=said), "t", 0)
                self.assertFalse(ok)
                self.assertIn("test t returned early: NOT RUN: X is off", line)
                self.assertNotRegex(line, "survived|caught")

    def test_a_skip_under_the_mutant_is_an_error(self):
        ok, line = mutate.judge("HOST SKIP s::m::t: needs CONFIG_X=y\n" + output(), "t", 0)
        self.assertEqual((ok, line), (False, "error: with the mutant, test t returned early, it needs CONFIG_X=y: "
                                             "the row's args name kconfig:CONFIG_X=y"))

    def test_another_test_that_did_not_run_says_nothing_of_this_one(self):
        out = "test m::t ... ok\n" + output("t_too", "NOT RUN: X is off")
        self.assertEqual(mutate.judge_unmutated(out, "t", 0), (True, ""))
        self.assertEqual(mutate.judge(out, "t", 0), (False, "survived: t passed"))
        self.assertTrue(mutate.judge(out.replace("t ... ok", "t ... FAILED", 1), "t", 101)[0])

    def test_a_mutant_names_the_options_its_test_needs(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d, "tests/host/s/src")
            src.mkdir(parents=True)
            (src / "lib.rs").write_text(SOURCE)
            presets = {"p": {"CONFIG_A=y"}}
            for args, cell, right in (("-", {"CONFIG_A=y"}, True), ("-", set(), False), ("kconfig:CONFIG_A=y", set(), True),
                                      ("kconfig:CONFIG_A=n", {"CONFIG_A=y"}, False), ("kconfig:CONFIG_A=y", {"CONFIG_B=y"}, False),
                                      ("kconfig:CONFIG_A=y+CONFIG_B=n", {"CONFIG_B=y"}, True), ("preset:p", set(), True),
                                      ("preset:p", {"CONFIG_A=y", "CONFIG_B=y"}, True), ("preset:p kconfig:CONFIG_B=y", set(), False)):
                row = dict(id="x", file="f", snippet="", replacement="", suite="s", test="told", args=args, line=1)
                errs = mutate.unnamed_needs(d, [row], lambda _root, preset: host_skips.Cell(presets.get(preset, cell)))
                self.assertEqual(errs == [], right, (args, cell, errs))


if __name__ == "__main__":
    unittest.main()
