#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The job of the mutants with no gate row (tools/gate/nightly_mutants.py), and `mutate.py --check` on who runs a mutant.
A small tree of its own and a stub cargo: nothing is built.
Run: python3 tests/host/gate-tools-tests/test_nightly_mutants.py"""
import contextlib
import io
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(REPO / "tools/gate"), str(REPO / "tools/test")]
import mutate  # noqa: E402
import nightly_mutants  # noqa: E402

# Says which suite ran, on which tree and when; the guard fails on a mutated tree unless the source says it sleeps.
CARGO = '''#!/usr/bin/env python3
import os, pathlib, sys, time
if "--no-run" in sys.argv: sys.exit(0)
suite = pathlib.Path.cwd().name
src = pathlib.Path("../../../crates/x/src/%s.rs" % suite).read_text()
log = open(os.environ["STUB_LOG"], "a")
def say(what): log.write("%s %s %s %s\\n" % (what, suite, "mutated" if "BUG" in src else "clean", os.environ["CARGO_BUILD_JOBS"])); log.flush()
say("start"); time.sleep(0.15); say("end")
red = "BUG" in src and "BUG-ASLEEP" not in src
print("test %s ... %s" % (sys.argv[-1], "FAILED" if red else "ok"))
sys.exit(101 if red else 0)
'''
JOB_ROW = "mutants\tnice python3 tools/gate/nightly_mutants.py\t-\n"


class Tree(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        self.root = self.dir / "repo"
        mutants = []
        for suite, n in (("a-tests", 3), ("b-tests", 2), ("c-tests", 1)):
            self.put(f"tests/host/{suite}/Cargo.toml", "[package]\n")
            self.put(f"tests/host/{suite}/src/lib.rs", "#[test]\nfn guard() {}\n#[test]\nfn other() {}\n")
            self.put(f"crates/x/src/{suite}.rs", "".join(f"line_{i};\n" for i in range(4)))
            mutants += [f"{suite[0]}-{i}\tcrates/x/src/{suite}.rs\tline_{i};\tBUG;\t{suite}\t{'guard' if i % 2 else 'other'}\t-\n" for i in range(n)]
        mutants.append("rowed\tcrates/x/src/a-tests.rs\tline_3;\tBUG;\ta-tests\tguard\t-\n")
        self.mutants = "".join(mutants)
        self.put("tools/test/mutants.tsv", self.mutants)
        self.put("tools/test/mutate.py", f"import sys\nsys.path.insert(0, {str(REPO / 'tools/test')!r})\nimport mutate\nsys.exit(mutate.main(sys.argv[1:]))\n")
        self.put("tools/gate/rows/x.sh", '# host_job mutant_row "a comment" a-0\nhost_job mutant_row "a: canary" \\\n    rowed\n')
        self.put("tools/gate/rows/nightly/m.tsv", JOB_ROW)
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        subprocess.run(["git", "-C", str(self.root), "add", "-A"], check=True)
        (self.dir / "cargo").write_text(CARGO)
        (self.dir / "cargo").chmod(0o755)

    def put(self, rel, text):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)

    def check(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            rc = mutate.check(str(self.root))
        return rc, out.getvalue()

    def job(self, *argv, free=100, stop=False):
        log, out = self.dir / "cargo.log", io.StringIO()
        log.write_text("")
        env = {"AZOS_OUT": str(self.dir / "out"), "CARGO": str(self.dir / "cargo"), "STUB_LOG": str(log), "KCONFIG_CONFIG": "none"}
        held = self.dir / "STOP"
        held.touch() if stop else held.unlink(missing_ok=True)
        with patch.dict(os.environ, env), patch.object(nightly_mutants.nightly_rows, "STOP", held), \
                patch.object(nightly_mutants.shutil, "disk_usage", lambda _: shutil._ntuple_diskusage(0, 0, free << 30)), \
                contextlib.redirect_stdout(out):
            os.environ.pop("CARGO_BUILD_JOBS", None)
            rc = nightly_mutants.main(list(argv), self.root)
        return rc, out.getvalue(), [ln.split() for ln in log.read_text().splitlines()]


class Check(Tree):
    def test_the_nightly_job_is_enough(self):
        self.assertEqual(self.check(), (0, "mutate: 7 mutants, 7 rows\n"))

    def test_a_mutant_nothing_runs_is_red(self):
        for text in ("", "# " + JOB_ROW, JOB_ROW.replace("nightly_mutants", "nightly_other")):
            self.put("tools/gate/rows/nightly/m.tsv", text)
            rc, out = self.check()
            self.assertEqual((rc, out.count("nothing runs it")), (1, 6), out)
            self.assertNotIn("rowed: nothing", out)

    def test_a_row_naming_no_mutant_is_red(self):
        self.put("tools/gate/rows/y.sh", 'host_job mutant_row "gone: canary" gone\n')
        rc, out = self.check()
        self.assertEqual(rc, 1)
        self.assertIn("'gone: canary' names mutant gone", out)

    def test_a_configuration_from_the_gate_row_is_red(self):
        for call in ('KCONFIG_CONFIG="$cfg" host_job mutant_row "a: one" a-0', 'KCONFIG_CONFIG="$cfg" mutant_row "a: one" \\\n    a-0'):
            self.put("tools/gate/rows/y.sh", "    " + call + "\n")
            rc, out = self.check()
            self.assertEqual((rc, out.count("a-0: its gate row sets KCONFIG_CONFIG")), (1, 1), out)
        self.put("tools/gate/rows/y.sh", 'KCONFIG_CONFIG="$cfg" host_job other_row "b"\nhost_job mutant_row "a: one" a-0\n')
        self.assertEqual(self.check()[0], 0)


class Job(Tree):
    def test_every_mutant_without_a_row_is_caught(self):
        rc, out, _ = self.job()
        self.assertEqual(rc, 0, out)
        self.assertIn("nightly mutants: 6 of 6 caught, 3 suites", out)
        self.assertNotIn("rowed", out)

    def test_a_suite_builds_its_clean_tree_once(self):
        _, _, log = self.job()
        for suite in ("a-tests", "b-tests"):
            trees = [t for what, s, t, _ in log if s == suite and what == "start"]
            self.assertEqual(trees, sorted(trees), "a clean run after a mutant builds the clean tree again")
        self.assertEqual(sum(t == "mutated" and what == "start" for what, _, t, _ in log), 6)

    def test_two_suites_at_once_with_half_the_cpus(self):
        _, _, log = self.job()
        now = most = 0
        for what, *_ in log:
            now += 1 if what == "start" else -1
            most = max(most, now)
        self.assertEqual(most, 2)
        self.assertEqual({jobs for *_, jobs in log}, {str(max(1, os.cpu_count() // 2))})

    def test_a_survivor_is_red_and_named(self):
        self.put("tools/test/mutants.tsv", self.mutants.replace("line_1;\tBUG;\tb-tests", "line_1;\tBUG-ASLEEP;\tb-tests"))
        rc, out, _ = self.job()
        self.assertEqual(rc, 1)
        self.assertIn("b-tests... 1 of 2 caught\n      b-1: survived", out)
        self.assertIn("5 of 6 caught", out)

    def test_a_suite_that_did_not_run_is_red(self):
        for how, why in (({"stop": True}, "held by STOP-LAUNCH"), ({"free": 3}, "only 3 GB free")):
            rc, out, log = self.job(**how)
            self.assertEqual((rc, log), (1, []))
            self.assertEqual(out.count("did not run: " + why), 6, out)

    def test_a_runner_that_says_nothing_is_red(self):
        self.put("tools/test/mutate.py", "")
        rc, out, _ = self.job()
        self.assertEqual((rc, out.count("no verdict (exit 0")), (1, 6), out)

    def test_an_unknown_suite_is_red(self):
        self.assertEqual(self.job("--only", "z-tests")[0], 1)


class RealTree(unittest.TestCase):
    def test_the_job_has_a_nightly_row_and_a_configuration(self):
        self.assertTrue(mutate.nightly_job(str(REPO)))
        self.assertEqual(mutate.run_by_nothing(str(REPO)), [])
        cell = nightly_mutants.CELL.search((REPO / "tools/gate/ci/ci_check.sh.in").read_text())[1]
        self.assertTrue((REPO / "config/defconfigs" / (cell + ".config")).is_file())

    def test_every_row_call_is_read(self):
        text = "\n".join(mutate.read_code(str(REPO), p) for p in mutate.ROW_FILES)
        calls = len(re.findall(r"\bmutant_row +\"", text))
        self.assertGreater(calls, 300)
        self.assertEqual(calls, len(mutate.gate_row_ids(str(REPO))))


if __name__ == "__main__":
    unittest.main()
