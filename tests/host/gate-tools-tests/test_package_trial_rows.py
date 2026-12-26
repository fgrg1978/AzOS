#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The judges of the package rows (tools/gate/rows/ota-pkg.sh: rollback after bad boots, power cut) on written consoles, and
which package rows each ISA has. No QEMU runs here.
Run: python3 tests/host/gate-tools-tests/test_package_trial_rows.py"""
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools/gate"))
import gate_rows  # noqa: E402

APPLIED = "[PKG] 1 package(s) applied: 1 row(s) merged into the topology, {} new{}\n"
TRIAL = APPLIED.format(1, ", on trial until the boot is confirmed")
AGAIN = APPLIED.format(0, "")
WAIT = "[PKG] trial of snapshot 4 not confirmed yet (1 unconfirmed boot(s)); no new package this boot\n"
BACK = "[PKG] trial of snapshot 4 rolled back (Unconfirmed): APPS/ restored, 1 package(s) removed\n"
START = "[compmgr] start PKGHELLO.ELF\n"
GOOD = "[OTA] Boot marked good (slot=A)\n"
LIST = "pkg-hello   1.0.0      " + "ab" * 32 + "\n"
SAFE = "[RECOVERY] armed: SAFE MODE\n"


class PackageTrialRows(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        core = (REPO / "tools/gate/ci/area/gate-rows.sh").read_text()
        fns = gate_rows.functions((REPO / "tools/gate/rows/ota-pkg.sh").read_text())
        trap = re.search(r"^otae2e_trap\(\) \{.*\}$", core, re.M)[0]
        cls.lib = "\n".join([trap, fns["pkgtrial_rollback_judge"][2], fns["pkgtrial_cut_judge"][2]])

    def judge(self, name, *consoles):
        with tempfile.TemporaryDirectory() as d:
            logs = []
            for i, text in enumerate(consoles):
                logs.append(f"{d}/boot{i}.log")
                Path(logs[-1]).write_text(text)
            run = subprocess.run(["bash", "-c", self.lib + f'\n{name} "$@"', "judge", *logs], text=True,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
        return run.stdout.strip()

    def rollback(self, first=TRIAL, second=WAIT + AGAIN, last=BACK + AGAIN + START + GOOD + LIST):
        return self.judge("pkgtrial_rollback_judge", first, second, last)

    def test_the_old_version_must_come_back_in_a_working_machine(self):
        self.assertEqual(self.rollback(), "")
        self.assertIn("not applied on trial", self.rollback(first=AGAIN))
        self.assertIn("did not find the trial", self.rollback(second=AGAIN))
        self.assertIn("not rolled back", self.rollback(last=WAIT + AGAIN + START + GOOD + LIST))
        self.assertIn("safe mode", self.rollback(last=BACK + SAFE))
        self.assertIn("did not come back", self.rollback(last=BACK + GOOD + LIST))
        self.assertIn("not confirmed", self.rollback(last=BACK + AGAIN + START + LIST))
        self.assertIn("old version alone", self.rollback(last=BACK + AGAIN + START + GOOD + LIST + LIST.replace("1.0.0", "2.0.0")))
        self.assertIn("a boot stopped", self.rollback(second=WAIT + "!!! KERNEL PANIC !!!\n"))

    def test_the_package_must_be_whole_after_the_cuts(self):
        whole = TRIAL + START + GOOD
        cut = lambda last, *before: self.judge("pkgtrial_cut_judge", last, *before)  # noqa: E731
        self.assertEqual(cut(whole, GOOD, TRIAL), "")
        self.assertIn("did not open", cut(whole, "[PKG] the staging volume's state cannot be read (Io): no package applied\n"))
        self.assertIn("not applied", cut(GOOD, GOOD))
        self.assertIn("not confirmed", cut(TRIAL + START, GOOD))

    def test_each_isa_has_every_package_row(self):
        rows = (REPO / "tools/gate/rows")
        calls = "".join(f.read_text() for f in rows.rglob("*.sh"))
        for isa in ("aarch64", "riscv64", "x86_64"):
            for act in ("azpkg outdated and upgrade", "package removed from the shell", "package removed from the shell, control",
                        "package upgrade rolls back after bad boots", "package survives a power cut"):
                self.assertIn(f'par "{isa}: {act}" ', calls)


if __name__ == "__main__":
    unittest.main()
