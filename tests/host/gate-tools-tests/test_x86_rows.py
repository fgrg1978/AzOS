# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Exercise the TSC and asym row verdicts on stubs, without building or booting."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
WATCHDOG = "[TIMER] watchdog: TSC against the HPET every 500 ms, bound 20000 ppm (prio 16, CPU 2)\n"
SCHED = "[SCHED] Starting scheduler on boot CPU\n"
DEMOTION = ("[TIMER] TSC demoted: it ran +80000 ppm from the HPET (bound 20000 ppm); the clock is the HPET from now on\n"
            "[TIMER] the HPET clock runs: 500 ms over one 500 ms interval\n")
ASYM = "asym_admission_within_one_class"
NOISY = ("a_reservation_pins_memory_at_a_fair_priority", "ipc_fastpath_switches_directly_beside_a_reservation")

STUBS = r"""
source tools/gate/rows/arch-x86_64.sh
source tools/gate/rows/records.sh
source tools/gate/ci/area/gate-rows.sh
par() { :; }
par_ready() { :; }
ok() { echo VERDICT-OK; }
bad() { echo VERDICT-BAD; }
make() { :; }
logged() { "$@"; }
x86_kbuild() { :; }
gate_defc() { echo test; }
python3() { echo 2; }
ktest_cpu_skip() { return 1; }
ktest_host_skip() { return 1; }
stall_report() { :; }
x86_qemu() {
    if [ "${X86_MACHINE:-}" = q35 ] && [ "$6" -lt 3 ]; then
        printf '%s\n' '[TIMER] every CPU is real-time: no tsc-watchdog task' >"$2"
    else
        printf '%s' "$STUB_LOG" >"$2"
    fi
    X86_QRC="$STUB_QRC"
}
ASYM_X86_RUN_Y=""
gate_rows_x86_tsc_watchdog_row
gate_rows_x86_ktest_row
gate_rows_asym_x86_row
"""


class X86Rows(unittest.TestCase):
    def verdict(self, log, *args, qrc=3):
        with tempfile.TemporaryDirectory() as tmp:
            run = subprocess.run(["bash", "-uo", "pipefail", "-c", STUBS + '\n"$@"', "test", *args],
                                 cwd=REPO, env={**os.environ, "CI_LOG_DIR": tmp, "AZOS_OUT": tmp,
                                                "STUB_LOG": log, "STUB_QRC": str(qrc)},
                                 text=True, capture_output=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertNotEqual("VERDICT-OK" in run.stdout, "VERDICT-BAD" in run.stdout, run.stdout)
        return "VERDICT-OK" in run.stdout

    def test_watchdog_has_a_cpu(self):
        self.assertTrue(self.verdict(WATCHDOG + SCHED, "x86_tsc_watchdog_row", "watchdog", "PASS"))
        self.assertTrue(self.verdict(WATCHDOG + SCHED + DEMOTION, "x86_tsc_watchdog_row", "watchdog", "FAIL"))

    def test_watchdog_line_is_required(self):
        for log in (SCHED, WATCHDOG.replace("CPU 2", "CPU 1") + SCHED):
            for mode in ("PASS", "FAIL"):
                self.assertFalse(self.verdict(log + (DEMOTION if mode == "FAIL" else ""),
                                              "x86_tsc_watchdog_row", "watchdog", mode))

    def test_skew_must_demote(self):
        self.assertFalse(self.verdict(WATCHDOG + SCHED, "x86_tsc_watchdog_row", "watchdog", "FAIL"))

    def test_asym_judges_its_failure(self):
        for noisy in NOISY:
            log = f"1..2\nnot ok 1 - {ASYM}\nnot ok 2 - {noisy}\n# ktest: 2 tests, 0 passed, 2 failed (x86)\n"
            self.assertTrue(self.verdict(log, "asym_x86_row", "asym", "y", ASYM, "asym-admit-skip"))
            self.assertFalse(self.verdict(log.replace("not ok 1", "ok 1").replace("0 passed, 2 failed", "1 passed, 1 failed"),
                                          "asym_x86_row", "asym", "y", ASYM, "asym-admit-skip"))

    def test_asym_needs_every_target(self):
        log = f"1..2\nnot ok 1 - {ASYM}\nok 2 - asym_classes_installed\n# ktest: 2 tests, 1 passed, 1 failed (x86)\n"
        self.assertFalse(self.verdict(log, "asym_x86_row", "asym", "y", f"{ASYM} asym_classes_installed", "canary"))

    def test_clean_asym_stays_strict(self):
        log = f"1..2\nok 1 - {ASYM}\nok 2 - {NOISY[0]}\n# ktest: 2 tests, 2 passed, 0 failed (x86)\n"
        self.assertTrue(self.verdict(log, "asym_x86_row", "asym", "y", "", "", qrc=1))
        self.assertFalse(self.verdict(log.replace("ok 2", "not ok 2").replace("2 passed, 0 failed", "1 passed, 1 failed"),
                                      "asym_x86_row", "asym", "y", "", ""))


if __name__ == "__main__":
    unittest.main()
