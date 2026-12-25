# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""`abitest_verdict`: a boot that ran fewer checks, more checks or one failed check is no pass."""
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PIECE = ROOT / "tools/gate/ci/area/gate-rows.sh"
ROWS = [ROOT / "tools/gate/rows/userspace.sh", ROOT / "tools/gate/rows/mm.sh"]


def source(name="abitest_verdict"):
    return re.search("^" + name + r"\(\) \{.*?^\}$", PIECE.read_text(), re.M | re.S)[0]


class AbitestVerdict(unittest.TestCase):
    def setUp(self):
        self.want = int(re.search(r"\bwant=(\d+)", source())[1])

    def verdict(self, ran, end="[ABITEST] ALL PASSED", failed="", isa=None):
        log = "" if ran is None else "[ABITEST]   ok   a check rc=0\r\n%s[ABITEST] %d check(s) run\r\n%s\r\n" % (
            failed and "[ABITEST]  FAIL  %s rc=0\r\n" % failed, ran, end)
        with tempfile.TemporaryDirectory() as d:
            f = Path(d, "log")
            f.write_text(log)
            args = [str(f)] if isa is None else [str(f), isa]
            r = subprocess.run(["bash", "-c", source() + '\nabitest_verdict "$@"', "bash", *args],
                               capture_output=True, text=True, check=True)
        return r.stdout.strip()

    def test_thread_object_counts(self):
        for isa, want in (("arm", 9), ("rv", 9), ("x86_64", 10)):
            groups = ["proc objects"] + ["thread handle"] * 4 + ["args"] + ["tls"] * (want - 6)
            for n in (want - 1, want, want + 1):
                log = "[ABITEST]   ok   threads: a refused thread ends alone rc=7\n"
                log += "".join(f"[ABITEST]   ok   {g}: check rc=0\n" for g in (groups + ["args"])[:n])
                run = subprocess.run(["bash", "-c", source("thread_object_verdict")
                                      + '\nthread_object_verdict /dev/stdin "$1"', "test", isa],
                                     input=log, text=True, capture_output=True, check=True)
                self.assertEqual(run.stdout == "", n == want, (isa, n, run.stdout))

    def test_every_check_passed(self):
        self.assertEqual(self.verdict(self.want), "")

    def test_other_number_is_red(self):
        for ran in (self.want - 1, self.want + 1):
            self.assertIn("ran %d checks" % ran, self.verdict(ran))
            self.assertIn("ran %d checks" % ran, self.verdict(ran, isa="arm"))

    def test_a_seeded_pool_runs_four_more(self):
        end = "[ABITEST] entropy pool: seeded on this boot\r\n[ABITEST] ALL PASSED"
        for ran in range(self.want, self.want + 6):
            self.assertEqual(self.verdict(ran, end) == "", ran == self.want + 4, ran)

    def test_no_failure_is_forgiven(self):
        self.assertIn("rdtime native", self.verdict(self.want, "[ABITEST] FAILED: 1 check(s)", "vdso flags bit 0: rdtime native"))

    def test_unfinished_boot_is_red(self):
        self.assertIn("summary", self.verdict(None))
        self.assertIn("ALL PASSED", self.verdict(self.want, "[ABITEST] PANIC"))

    def test_no_check_is_red(self):
        for isa in ("arm", "rv"):
            self.assertIn("no check", self.verdict(0, isa=isa))

    def test_generic_riscv64_verdict(self):
        ran = self.want + 1
        self.assertEqual(self.verdict(ran, isa="rv"), "")
        self.assertIn("summary", self.verdict(None, isa="rv"))
        self.assertIn("ALL PASSED", self.verdict(ran, "[ABITEST] PANIC", isa="rv"))
        self.assertIn("a check", self.verdict(ran, failed="a check", isa="rv"))

    def test_rows_forgive_nothing(self):
        for row in ROWS:
            text = row.read_text()
            self.assertNotIn("rdtime native", text, "%s forgives a FAIL line" % row.name)
        self.assertEqual(sum(r.read_text().count('"$(abitest_verdict "$log")"') for r in ROWS), 2)
        self.assertEqual(ROWS[0].read_text().count('"$(abitest_verdict "$log" "$isa")"'), 1,
                         "the Generic boot does not ask abitest_verdict for its ISA")


if __name__ == "__main__":
    unittest.main()
