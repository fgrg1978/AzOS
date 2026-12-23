#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""A ktest row is no pass when a test skipped for want of CPUs on a machine that has them, and a row
whose CPU feature the model lacks is a named skip. Every kernel test that wants CPUs skips, never fails.
Run: python3 tests/host/gate-tools-tests/test_ktest_prereq.py"""
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools/lib"))
sys.path.insert(0, str(REPO / "tools/gate"))
import gate_rows  # noqa: E402

SKIP = "ok 7 - tlb_shootdown_cross_cpu # SKIP needs 2 CPUs (the shooter and a target)\n"
PLAIN = "ok 7 - tlb_shootdown_cross_cpu\n"
POE_ABSENT = "[ISA] aarch64 bti=on poe=probed-absent pie=on\n"
POE_PRESENT = "[ISA] aarch64 bti=on poe=on pie=on\n"


class KtestPrereq(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fns = gate_rows.functions((REPO / "tools/gate/ci/layers.sh").read_text())
        cls.lib = "\n".join(fns[n][2] for n in ("ktest_cpu_skip", "ktest_isa_absent", "estop_deadman_early"))

    def run_fn(self, call, log, env=""):
        with tempfile.NamedTemporaryFile("w", suffix=".log") as f:
            f.write(log)
            f.flush()
            return subprocess.run(["bash", "-c", self.lib + f"\n{env} {call} {f.name}"], text=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def cpu_skip(self, log, cpus):
        with tempfile.NamedTemporaryFile("w", suffix=".log") as f:
            f.write(log)
            f.flush()
            return subprocess.run(["bash", "-c", self.lib + f"\nktest_cpu_skip {f.name} {cpus}"], text=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE).returncode

    def test_a_cpu_skip_on_a_4_cpu_machine_is_named(self):
        self.assertEqual(self.cpu_skip(SKIP, 4), 0)

    def test_a_cpu_skip_on_a_1_cpu_machine_is_expected(self):
        self.assertEqual(self.cpu_skip(SKIP, 1), 1)

    def test_no_skip_is_no_finding(self):
        self.assertEqual(self.cpu_skip(PLAIN, 4), 1)

    def test_another_skip_reason_is_not_a_cpu_skip(self):
        self.assertEqual(self.cpu_skip("ok 9 - kasan # SKIP the kernel address sanitizer is off\n", 4), 1)

    def test_an_absent_feature_skips_the_row(self):
        self.assertEqual(self.run_fn("ktest_isa_absent", POE_ABSENT, "KTEST_SKIP_ISA=poe=probed-absent").returncode, 0)

    def test_a_present_feature_runs_the_row(self):
        self.assertNotEqual(self.run_fn("ktest_isa_absent", POE_PRESENT, "KTEST_SKIP_ISA=poe=probed-absent").returncode, 0)

    def test_a_row_without_the_field_never_skips(self):
        self.assertNotEqual(self.run_fn("ktest_isa_absent", POE_ABSENT).returncode, 0)

    def test_a_dead_man_after_the_last_release_is_the_teardown(self):
        log = "[ESTOP-IN] RELEASE verified A\n[ESTOP-IN] RELEASE verified B\n[ESTOP-IN] dead-man: no heartbeat\n"
        self.assertEqual(self.run_fn("estop_deadman_early", log).returncode, 1)

    def test_a_dead_man_between_the_releases_fails_the_row(self):
        log = "[ESTOP-IN] RELEASE verified A\n[ESTOP-IN] dead-man: no heartbeat\n[ESTOP-IN] RELEASE verified B\n"
        self.assertEqual(self.run_fn("estop_deadman_early", log).returncode, 0)

    def test_no_dead_man_passes(self):
        self.assertEqual(self.run_fn("estop_deadman_early", "[ESTOP-IN] RELEASE verified A\n").returncode, 1)

    def test_the_release_row_asks_the_helper(self):
        text = (REPO / "tools/gate/ci/ci_check.sh.in").read_text()
        self.assertIn('|| estop_deadman_early "$log"; }; then', text)

    def test_both_ktest_rows_use_the_guards(self):
        text = (REPO / "tools/gate/rows/records.sh").read_text()
        self.assertEqual(len(re.findall(r'ktest_cpu_skip "\$log"', text)), 2)
        self.assertEqual(len(re.findall(r'ktest_host_skip "\$log" "\$\{KTEST_QEMU_EXTRA:-\}"', text)), 2)
        self.assertEqual(len(re.findall(r'ktest_isa_absent "\$log"', text)), 1)

    def test_the_poe_rows_name_the_field(self):
        text = (REPO / "tools/gate/rows/arch-aarch64.sh").read_text()
        self.assertEqual(len(re.findall(r"KTEST_SKIP_ISA=poe=probed-absent", text)), 2)

    def test_no_kernel_test_fails_for_want_of_cpus(self):
        bad = []
        for path in (REPO / "kernel/src").rglob("*.rs"):
            for n, line in enumerate(path.read_text().splitlines(), 1):
                if re.search(r'return Err\("needs (a second|[0-9]+) CPUs?', line):
                    bad.append(f"{path.relative_to(REPO)}:{n}")
        self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main()
