# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""check_fast.py: a test that skips for want of what the boot has is a failure. Canary: let the
reason pass the filter, or drop the MUST_RUN or a HOST_SKIPS row, and its case fails."""
import contextlib
import importlib.util
import io
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location("check_fast", ROOT / "tools/gate/check_fast.py")
CF = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CF)

PAC = "a64_user_pac_keys_differ_between_processes"


def judge(isa, text, config_lines=(), registry=()):
    CF.RESULTS.clear()
    out = io.StringIO()
    with tempfile.TemporaryDirectory() as d:
        cfg = Path(d) / "config"
        cfg.write_text("\n".join(config_lines) + "\n")
        with mock.patch.dict(os.environ, {"CHECK_FAST_CONFIG": str(cfg)}), \
             mock.patch.object(CF, "registered", return_value=list(registry)), \
             contextlib.redirect_stdout(out):
            CF.judge_skips(isa, text)
    return list(CF.RESULTS), out.getvalue()


LAYERS = ROOT / "tools/gate/ci/layers.sh"


def host_skip(log, qemu_args):
    lib = "\n".join(re.findall(r"^ktest_host_skip\(\) \{.*?^\}", LAYERS.read_text(), re.M | re.S))
    got = subprocess.run(["bash", "-c", lib + '\nktest_host_skip "$1" "$2"', "-", log, qemu_args], text=True, stdout=subprocess.PIPE)
    return got.returncode, got.stdout


def kernel_cpu_count_reasons():
    out = set()
    for base in ("kernel/src", "crates"):
        for path in (ROOT / base).rglob("*.rs"):
            for m in re.finditer(r'skip!\(\s*"([^"]+)"', path.read_text(errors="replace")):
                if CF.MACHINE_SKIP.search(m.group(1)):
                    out.add(m.group(1))
    return sorted(out)


class CheckFastSkip(unittest.TestCase):
    def test_a_skip_for_want_of_harts_fails(self):
        for why in ("needs two harts", "needs 4 CPUs (one contender per CPU)",
                    "these interleavings need a second CPU"):
            with self.subTest(why=why):
                res, out = judge("rv", "ok 7 - some_test # SKIP %s\n" % why)
                self.assertEqual(res, [False, True])
                self.assertIn("some_test", out)

    def test_a_skip_for_the_configuration_is_not_a_failure(self):
        for why in ("needs CPU_HOTPLUG: the `ktest hotplug` rows", "no boot disk behind the request layer",
                    "needs SCHED_ASYM_CPUS and CPUs that differ"):
            with self.subTest(why=why):
                self.assertEqual(judge("rv", "ok 7 - t # SKIP %s\n" % why)[0], [True, True])

    def test_a_listed_test_must_run_when_its_configuration_is_on(self):
        text = "ok 3 - %s # SKIP needs FEAT_PAuth and A64_PAUTH_PROC_KEYS\n" % PAC
        res, _ = judge("arm", text, ["CONFIG_A64_PAUTH_PROC_KEYS=y"], [PAC])
        self.assertEqual(res, [True, True, False])
        res, _ = judge("arm", "ok 3 - %s\n" % PAC, ["CONFIG_A64_PAUTH_PROC_KEYS=y"], [PAC])
        self.assertEqual(res, [True, True, True])

    def test_a_listed_test_is_not_demanded_where_it_is_off_or_unregistered(self):
        text = "ok 3 - %s # SKIP needs FEAT_PAuth and A64_PAUTH_PROC_KEYS\n" % PAC
        self.assertEqual(judge("arm", text, [], [PAC])[0], [True, True])
        self.assertEqual(judge("arm", text, ["CONFIG_A64_PAUTH_PROC_KEYS=y"], [])[0], [True, True])

    def test_the_full_gate_filter_catches_every_reason_this_one_does(self):
        pattern = re.search(r"grep -aE '(\^ok [^']*)'", LAYERS.read_text()).group(1)
        reasons = kernel_cpu_count_reasons()
        self.assertTrue(reasons)
        for why in reasons:
            with self.subTest(why=why):
                line = "ok 1 - some_test # SKIP %s\n" % why
                hit = subprocess.run(["grep", "-aqE", pattern], input=line, text=True)
                self.assertEqual(hit.returncode, 0, "layers.sh ktest_cpu_skip misses: " + why)

    def test_a_skip_blamed_on_the_host_needs_its_line(self):
        lines = ["[SAFETY] the wheel loop stood still for 402 ms on CPU 0 (that CPU took no timer interrupt either), seen by the timer of CPU 1: e-stop latched\n",
                 "[SAFETY] kind 1 device 0 is held in its safe state: the op of task 68 had not returned 3000 us past its deadline, and its CPU 1 took no timer interrupt for 2900 us; moves are refused\n"]
        kernel = re.findall(r'skip!\("(the host stopped a CPU: [^"]+)"', (ROOT / "kernel/src/smokes/wheel_guard.rs").read_text())
        self.assertEqual(len(kernel), len(CF.HOST_SKIPS))
        for k, why in enumerate(kernel):
            skip = "ok 9 - motor_commander_exit_stops_its_wheels # SKIP %s\n" % why
            for before, icount, good in (("", "", False), (lines[1 - k], "", False), (lines[k], "", True), (lines[k], "-icount shift=0", False)):
                with self.subTest(why=why, before=before, icount=icount), tempfile.NamedTemporaryFile("w", suffix=".log") as f:
                    f.write(before + skip)
                    f.flush()
                    if not icount:
                        self.assertEqual(judge("arm", before + skip)[0], [True, good])
                    self.assertEqual(host_skip(f.name, icount), (1, "") if good else (0, skip))

    def test_a_latched_start_is_a_skip_only_beside_the_blank_disk(self):
        why = re.search(r'skip!\("(the start is latched: [^"]+)"', (ROOT / "kernel/src/smokes/wheel_guard.rs").read_text()).group(1)
        rows = (ROOT / "tools/gate/ci/ci_check.sh.in").read_text()
        blank = re.search(r'SCRATCH_QEMU="([^"]+)"', rows).group(1)
        said = "[SAFETY] ESTOP restored: no system volume. x\n"
        skip = "ok 9 - motor_commander_exit_stops_its_wheels # SKIP %s\n" % why
        for before, args, good in ((said, blank, True), ("", blank, False), (said, "", False)):
            with self.subTest(before=before, args=args), tempfile.NamedTemporaryFile("w", suffix=".log") as f:
                f.write(before + skip)
                f.flush()
                self.assertEqual(host_skip(f.name, args), (1, "") if good else (0, skip))
        self.assertEqual(judge("rv", said + skip)[0], [True, False])

    def test_a_list_that_names_another_is_read_whole(self):
        text = 'KTEST_A_SILENCED="one two"\n    KTEST_B_CANARIED="$KTEST_A_SILENCED three"\n'
        with mock.patch.object(CF.azos_tools, "gate_text", return_value=text):
            self.assertEqual(CF.gate_vars()["KTEST_B_CANARIED"], "one two three")
        for isa in CF.SETS:
            self.assertFalse([n for n in CF.canary_plan(isa)[1] if "$" in n])


if __name__ == "__main__":
    unittest.main()
