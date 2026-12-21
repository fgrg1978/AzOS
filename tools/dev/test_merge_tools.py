#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Tests of tools/dev/merge_gate_rows.py (end to end through `git merge`, in a scratch repo)
and of azos_tools.gate_sources(). No QEMU, no network.

The canary of the merge tests: the same two-branches-append merge without the .gitattributes
line conflicts under git's line merge, so a green clean merge is the driver's doing."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = azos_tools.ROOT
GATE_ROWS = "tools/gate/rows/gate.tsv"
HOOKS = "tools/lint/areas/build-gate/compile_time_hooks.tsv"
BASE = {GATE_ROWS: "# header\na\tn1\tx/**\nb\tn2\ty/**\n",
        HOOKS: "# header\nfoo-canary\tconst\tkernel/src/a.rs\nbar-smoke\tpending\t\n"}


def git(cwd, *args, check=True):
    r = subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false",
                        "-C", cwd, *args], capture_output=True, text=True)
    if check and r.returncode:
        raise RuntimeError("git %s: %s%s" % (" ".join(args), r.stdout, r.stderr))
    return r


class MergeDriver(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="merge-tools-")
        git(self.d, "init", "-q", "-b", "main")
        os.makedirs(os.path.join(self.d, "tools/dev"))
        shutil.copy(os.path.join(ROOT, "tools/dev/merge_gate_rows.py"), os.path.join(self.d, "tools/dev/"))
        shutil.copy(os.path.join(ROOT, ".gitattributes"), self.d)
        subprocess.run(["bash", os.path.join(ROOT, "tools/dev/install_merge_drivers.sh"), self.d],
                       check=True, capture_output=True)
        for rel, text in BASE.items():
            self.put(rel, text)
        git(self.d, "add", "-A")
        git(self.d, "commit", "-qm", "base")

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def put(self, rel, text):
        p = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(text)

    def get(self, rel):
        with open(os.path.join(self.d, rel)) as fh:
            return fh.read()

    def branch(self, name, rel, text):
        git(self.d, "checkout", "-q", "-b", name, "main")
        self.put(rel, text)
        git(self.d, "commit", "-qam", name)

    def merge(self, a, b):
        git(self.d, "checkout", "-q", a)
        return git(self.d, "merge", "--no-edit", b, check=False)

    def test_different_rows_merge_clean(self):
        for rel, tail_a, tail_b in ((GATE_ROWS, "ours\tn1\to/**\n", "theirs\tn2\tt/**\n"),
                                    (HOOKS, "a-canary\tconst\tx\n", "b-canary\tconst\ty\n")):
            self.branch("A" + rel[-6:-4], rel, BASE[rel] + tail_a)
            self.branch("B" + rel[-6:-4], rel, BASE[rel] + tail_b)
            r = self.merge("A" + rel[-6:-4], "B" + rel[-6:-4])
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            got = self.get(rel)
            self.assertIn(tail_a, got)
            self.assertIn(tail_b, got)
            git(self.d, "checkout", "-q", "main")

    def test_canary_without_driver_the_same_merge_conflicts(self):
        self.branch("A", GATE_ROWS, BASE[GATE_ROWS] + "ours\tn1\to/**\n")
        self.branch("B", GATE_ROWS, BASE[GATE_ROWS] + "theirs\tn2\tt/**\n")
        git(self.d, "config", "--unset", "merge.gaterows.driver")
        r = self.merge("A", "B")
        self.assertNotEqual(r.returncode, 0, "line merge was expected to conflict: the test would not discriminate")

    def test_same_row_changed_differently_conflicts(self):
        self.branch("A", GATE_ROWS, BASE[GATE_ROWS].replace("a\tn1\tx/**", "a\tn0\tx/** p/**"))
        self.branch("B", GATE_ROWS, BASE[GATE_ROWS].replace("a\tn1\tx/**", "a\tn2\tx/**"))
        r = self.merge("A", "B")
        self.assertNotEqual(r.returncode, 0)
        got = self.get(GATE_ROWS)
        self.assertIn("<<<<<<<", got)
        self.assertIn("p/**", got)
        self.assertIn("a\tn2\tx/**", got)

    def test_one_side_retiers_the_other_adds_a_dep(self):
        self.branch("A", GATE_ROWS, BASE[GATE_ROWS].replace("a\tn1", "a\tn2"))
        self.branch("B", GATE_ROWS, BASE[GATE_ROWS].replace("x/**", "x/** q/**"))
        r = self.merge("A", "B")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("a\tn2\tx/** q/**\n", self.get(GATE_ROWS))

    def test_deps_only_change_merges_as_a_set_for_gate_rows_but_not_for_hooks(self):
        self.branch("A", GATE_ROWS, BASE[GATE_ROWS].replace("x/**", "x/** p/**"))
        self.branch("B", GATE_ROWS, BASE[GATE_ROWS].replace("x/**", "x/** q/**"))
        r = self.merge("A", "B")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("a\tn1\tx/** p/** q/**\n", self.get(GATE_ROWS))
        git(self.d, "checkout", "-q", "main")
        self.branch("HA", HOOKS, BASE[HOOKS].replace("kernel/src/a.rs", "kernel/src/a.rs p"))
        self.branch("HB", HOOKS, BASE[HOOKS].replace("kernel/src/a.rs", "kernel/src/a.rs q"))
        self.assertNotEqual(self.merge("HA", "HB").returncode, 0)

    def test_same_row_changed_the_same_way_is_clean(self):
        t = BASE[GATE_ROWS].replace("a\tn1\tx/**", "a\tn1\tx/** p/**")
        self.branch("A", GATE_ROWS, t)
        self.branch("B", GATE_ROWS, t + "extra\tn1\t-\n")
        r = self.merge("A", "B")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.get(GATE_ROWS), t + "extra\tn1\t-\n")

    def test_dropped_row_stays_dropped(self):
        self.branch("A", GATE_ROWS, "# header\na\tn1\tx/**\n")
        self.branch("B", GATE_ROWS, BASE[GATE_ROWS] + "new\tn1\t-\n")
        r = self.merge("A", "B")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.get(GATE_ROWS), "# header\na\tn1\tx/**\nnew\tn1\t-\n")

    def test_branch_without_the_script_falls_back_to_line_merge(self):
        self.branch("A", GATE_ROWS, BASE[GATE_ROWS].replace("a\tn1\tx/**", "a\tn2\tx/**"))
        self.branch("B", GATE_ROWS, BASE[GATE_ROWS] + "theirs\tn2\tt/**\n")
        git(self.d, "checkout", "-q", "A")
        os.remove(os.path.join(self.d, "tools/dev/merge_gate_rows.py"))
        git(self.d, "commit", "-qam", "no script")
        r = git(self.d, "merge", "--no-edit", "B", check=False)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("theirs\tn2", self.get(GATE_ROWS))


class GateSources(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="gate-sources-")
        os.makedirs(os.path.join(self.d, "tools/gate/rows"))
        self.w("tools/gate/ci_check.sh", "one\ntwo\n")

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def w(self, rel, text):
        with open(os.path.join(self.d, rel), "w") as fh:
            fh.write(text)

    def test_main_only(self):
        self.assertEqual(azos_tools.gate_sources(self.d), ["tools/gate/ci_check.sh"])
        self.assertEqual(azos_tools.gate_text(self.d), "one\ntwo\n")

    def test_parts_follow_in_name_order_and_the_line_map_locates(self):
        self.w("tools/gate/rows/20-b.sh", "b1\nb2\nb3")
        self.w("tools/gate/rows/10-a.sh", "a1\n")
        self.assertEqual(azos_tools.gate_sources(self.d),
                         ["tools/gate/ci_check.sh", "tools/gate/rows/10-a.sh", "tools/gate/rows/20-b.sh"])
        self.assertEqual(azos_tools.gate_text(self.d), "one\ntwo\na1\nb1\nb2\nb3\n")
        self.assertEqual(azos_tools.gate_locate(2, self.d), ("tools/gate/ci_check.sh", 2))
        self.assertEqual(azos_tools.gate_locate(3, self.d), ("tools/gate/rows/10-a.sh", 1))
        self.assertEqual(azos_tools.gate_locate(6, self.d), ("tools/gate/rows/20-b.sh", 3))
        self.assertIsNone(azos_tools.gate_locate(7, self.d))

    def test_the_real_tree_has_the_main_script_first(self):
        self.assertEqual(azos_tools.gate_sources()[0], "tools/gate/ci_check.sh")


class SplitProof(unittest.TestCase):
    def test_self_test_including_the_lost_test_canary(self):
        r = subprocess.run([sys.executable, os.path.join(ROOT, "tools/dev/split_proof.py"), "--self-test"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_text_collection_round_trip_on_a_scratch_tree(self):
        d = tempfile.mkdtemp(prefix="split-proof-")
        try:
            sh = lambda *a: subprocess.run(a, cwd=d, capture_output=True, text=True, check=True)
            sh("git", "init", "-q")
            os.makedirs(os.path.join(d, "tools/gate"))
            for rel, text in (("tools/gate/rows_for_diff.py", "x = 1\n"),):
                with open(os.path.join(d, rel), "w") as fh:
                    fh.write(text)
            import split_proof
            a = {"files": ["a.rs"], "module": None, "text": dict(split_proof.text_multiset(["fn f() {}\nfn g() {}\n"])), "rows": {}}
            b = {"files": ["a.rs", "b.rs"], "module": None, "text": dict(split_proof.text_multiset(["mod g;\nfn f() {}\n", "fn g() {}\n"])), "rows": {}}
            self.assertEqual(split_proof.compare(a, b), [])
            c = dict(b, text=dict(split_proof.text_multiset(["mod g;\nfn f() {}\n", "fn g() { }\nfn h() {}\n"])))
            self.assertTrue(split_proof.compare(a, c))
        finally:
            shutil.rmtree(d, ignore_errors=True)


class GateSnapshot(unittest.TestCase):
    """The snapshot block of tools/gate/ci_check.sh, run in a fake gate whose body reads rows/."""

    def block(self):
        with open(os.path.join(ROOT, "tools/gate/ci_check.sh")) as fh:
            s = fh.read()
        return s[s.index("# bash reads a script while it runs it"):s.index("# qgrep:")]

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="gate-snap-")
        self.tmp = tempfile.mkdtemp(prefix="gate-snap-tmp-")
        os.makedirs(os.path.join(self.d, "tools/gate/rows"))
        self.rows = os.path.join(self.d, "tools/gate/rows/x.sh")
        with open(self.rows, "w") as fh:
            fh.write("echo old-rows\n")

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def gate(self, body):
        p = os.path.join(self.d, "tools/gate/ci_check.sh")
        with open(p, "w") as fh:
            fh.write("set -uo pipefail\n" + self.block() + body)
        return p

    def run_gate(self, p):
        return subprocess.run(["bash", p], capture_output=True, text=True, env=dict(os.environ, TMPDIR=self.tmp))

    def test_run_reads_the_copy_of_rows_not_the_edited_original_and_cleans_up(self):
        p = self.gate('printf "%s\\n" "$CI_GATE_SRC"\n'
                      'sed -i.bak "s/old-rows/new-rows/" "$CI_CHECK_DIR/gate/rows/x.sh"\n'
                      '. "$CI_GATE_SRC/rows/x.sh"\n[ -f "$CI_GATE_SRC/ci_check.sh" ] && echo script-there\n')
        r = self.run_gate(p)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("old-rows", r.stdout)
        self.assertNotIn("new-rows", r.stdout)
        self.assertIn("script-there", r.stdout)
        self.assertEqual(os.listdir(self.tmp), [], "the snapshot directory leaked")

    def test_a_refusal_exit_does_not_leak_the_directory(self):
        r = self.run_gate(self.gate('echo refusing; exit 2\n'))
        self.assertEqual(r.returncode, 2)
        self.assertEqual(os.listdir(self.tmp), [], "the snapshot directory leaked")

    def test_the_traps_after_the_snapshot_keep_calling_the_cleanup(self):
        with open(os.path.join(ROOT, "tools/gate/ci_check.sh")) as fh:
            self.assertIn("trap 'par_exit; ci_snap_cleanup' EXIT", fh.read())


if __name__ == "__main__":
    unittest.main()
