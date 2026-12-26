# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The CPUs of a gate row: a boot on fewer than QEMU gave it turns the row red, and a `captest-row` image, which has a
reservation on CPU 3, gets four or it halts at admission."""
from contextlib import redirect_stdout
from io import StringIO
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools/gate"))
import console_judge  # noqa: E402
import qemu_accel  # noqa: E402
START = re.compile(r"^( *)([a-z]\w*)\(\) \{")
SMP = re.compile(r"-smp (\d+)")


def functions(text):
    """(name, body) of every shell function, a nested one also on its own."""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        m = START.match(line)
        if not m or line.rstrip().endswith("}"):
            continue
        end = next((j for j in range(i + 1, len(lines)) if re.match(m[1] + r"\}", lines[j])), len(lines) - 1)
        yield m[2], "\n".join(l for l in lines[i:end + 1] if not l.lstrip().startswith("#"))


def short_of_cpus(text):
    """The functions that boot a `captest-row` image and name CPUs, but never four."""
    bad = []
    for name, body in functions(text):
        cpus = [int(n) for n in SMP.findall(body)]
        if not name.startswith("gate_rows_") and "captest-row" in body and cpus and max(cpus) < 4:
            bad.append(name)
    return bad


class RowCpus(unittest.TestCase):
    def test_captest_images_get_four_cpus(self):
        files = [*ROOT.glob("tools/gate/rows/*.sh"), *ROOT.glob("tools/gate/rows/*.d/*.sh"), *ROOT.glob("tools/gate/ci/area/*.sh")]
        texts = {f: f.read_text() for f in files}
        self.assertGreater(sum("captest-row" in t for t in texts.values()), 3)
        self.assertEqual({f.name: b for f, t in texts.items() if (b := short_of_cpus(t))}, {})

    def test_two_cpus_are_named(self):
        row = "    a_row() { # a_row <label>\n        x86_kbuild \"captest-row\" k\n        x86_qemu k l -smp %d\n    }\n"
        self.assertEqual(short_of_cpus(row % 2), ["a_row"])
        self.assertEqual(short_of_cpus(row % 4), [])


def boot(online, listed=4, ceiling=64):
    """The console of a boot whose firmware lists `listed` CPUs, on a kernel for `ceiling`."""
    said = "" if online is None else f"[SMP] {online} CPU(s) online\r\n"
    return (f"[SMP] CPUs from DTB: {listed}, booting {listed} (possible {listed}, nr_cpu_ids {listed}, NR_CPUS {ceiling})\r\n"
            f"{said}[SCHED] Starting scheduler on boot CPU \u2014 tasks will now preempt...\r\n")


class Online(unittest.TestCase):
    def judged(self, text, *given, row="aarch64 abitest"):
        """(exit code, output) of the judge on one console that QEMU opened once for each of `given` CPUs."""
        with tempfile.TemporaryDirectory() as d:
            log, reg = Path(d, "boot.log"), Path(d, "reg")
            log.write_text(text, newline="")
            reg.write_text("".join(f"{log}\t{n}\n" for n in given))
            with redirect_stdout(StringIO()) as out:
                rc = console_judge.judge(str(reg), row, console_judge.DEFAULT_ALLOW)
        return rc, out.getvalue()

    def test_a_boot_on_fewer_cpus_than_the_machine_is_red_though_the_kernel_did_not_warn(self):
        self.assertEqual(self.judged(boot(4), 4), (0, ""))
        rc, out = self.judged(boot(3, listed=3), 4)
        self.assertEqual(rc, 1)
        self.assertIn("[few-cpus] 3 of 4 CPUs online", out)
        self.assertEqual(self.judged(boot(4) + boot(1), 4)[0], 1, "the second boot of one machine")

    def test_a_kernel_that_does_not_say_its_cpus_is_red_once_it_runs_tasks(self):
        self.assertEqual(self.judged(boot(None), 1)[0], 1)
        self.assertEqual(self.judged("[MM] boot refused\n", 4)[0], 0)

    def test_a_kernel_for_fewer_cpus_runs_on_those(self):
        self.assertEqual(self.judged(boot(4, listed=8, ceiling=4), 8)[0], 0)
        self.assertEqual(self.judged(boot(3, listed=8, ceiling=4), 8)[0], 1)

    def test_a_log_of_two_machines_and_a_guest(self):
        self.assertEqual(self.judged(boot(2) + boot(4), 2, 4)[0], 0)
        self.assertEqual(self.judged(boot(4) + "[vm0] [SMP] 1 CPU(s) online\n", 4)[0], 0)

    def test_a_cpu_the_kernel_missed_itself_is_a_warning_of_its_own(self):
        text = "[SMP] WARNING: only 3/4 CPUs started \u2014 degraded to 3 online CPU(s)\n" + boot(3)
        rc, out = self.judged(text, 4)
        self.assertEqual((rc, "few-cpus" in out), (1, False))
        for row in ("asym cpu refused (x86)", "cpu lacks a feature refused (arm)", "x86_64: require SMAP offlines an AP without it"):
            self.assertEqual(self.judged(text, 4, row=row)[0], 0, row)

    def test_only_the_canary_row_may_lose_one(self):
        self.assertEqual(self.judged(boot(3), 4, row="smp: a missing CPU is seen (rv)")[0], 0)
        self.assertEqual(self.judged(boot(2), 4, row="smp: a missing CPU is seen (rv)")[0], 1)

    def test_the_cpus_of_a_command_line(self):
        for args, want in (([], 1), (["-smp", "4"], 4), (["-smp", "1", "-smp", "4"], 4), (["-smp", "cpus=2,maxcpus=8"], 2),
                           (["-smp", "sockets=2,cores=3,maxcpus=8"], 6), (["-smp", "8,sockets=2"], 8), (["-M", "raspi3b"], 4)):
            self.assertEqual(qemu_accel.cpus(args), want, args)

    def test_the_tap_notes_them_beside_the_console(self):
        with tempfile.TemporaryDirectory() as d:
            tap, real, reg = Path(d, "tap"), Path(d, "real"), Path(d, "reg")
            for at in (tap, real):
                at.mkdir()
            (tap / "qemu-system-riscv64").symlink_to(ROOT / "tools/gate/qemu_tap.py")
            fake = real / "qemu-system-riscv64"
            fake.write_text("#!/bin/sh\n")
            fake.chmod(0o755)
            env = dict(os.environ, CI_QTAP_REG=str(reg), PATH=f"{tap}:{real}:{os.environ['PATH']}")
            subprocess.run(["qemu-system-riscv64", "-smp", "3", "-serial", f"file:{d}/uart"], env=env, check=True, stdout=subprocess.PIPE)
            self.assertEqual(reg.read_text(), f"{d}/uart\t3\n")


if __name__ == "__main__":
    unittest.main()
