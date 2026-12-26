#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""ci_preflight refuses a run whose rows need a host tool PATH lacks, naming the tool, its fetch.py item and
the install line; a run whose rows need none of the missing tools goes on.
Run: python3 tests/host/gate-tools-tests/test_preflight.py"""
from pathlib import Path
import os
import shutil
import site
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools/lib"))
sys.path.insert(0, str(REPO / "tools/gate"))
import gate_rows  # noqa: E402

ALL = ["riscv64-unknown-elf-as", "mkfs.fat", "mcopy", "qemu-system-riscv64", "qemu-system-aarch64", "qemu-system-x86_64", "fdtput"]


class Preflight(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fns = gate_rows.functions((REPO / "tools/gate/ci/area/gate-rows.sh").read_text())
        pre = gate_rows.functions((REPO / "tools/gate/ci/preflight.sh").read_text())
        cls.lib = "qgrep() { grep \"$@\"; }\n" + fns["ci_isa_wanted"][2] + "\n" + fns["ci_wants_re"][2] + "\n" + pre["ci_preflight"][2]

    def run_preflight(self, present, tier="rows", isa="", tap=(), crypto=True):
        with tempfile.TemporaryDirectory() as d:
            bin_dir, tap_dir = Path(d, "bin"), Path(d, "qtap")
            bin_dir.mkdir()
            tap_dir.mkdir()
            for tool in present:
                Path(bin_dir, tool).write_text("#!/bin/sh\n")
                Path(bin_dir, tool).chmod(0o755)
            for tool in tap:
                Path(tap_dir, tool).write_text("#!/bin/sh\n")
                Path(tap_dir, tool).chmod(0o755)
            Path(bin_dir, "python3").write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
            Path(bin_dir, "python3").chmod(0o755)
            os.symlink(shutil.which("grep"), Path(bin_dir, "grep"))
            env = {"PATH": f"{tap_dir}:{bin_dir}", "CI_TIER": tier, "CI_ROWS_ISA": isa,
                   "CI_ROWS": "\n".join(line.partition("\t")[2] for line in isa.splitlines()),
                   "CI_QTAP_DIR": str(tap_dir), "REPO_ROOT": str(REPO), "QEMU": "qemu-system-riscv64", "HOME": d,
                   "PYTHONUSERBASE": site.getuserbase()}  # the packages of the caller stay in sight of the new HOME
            if not crypto:
                Path(d, "block/cryptography").mkdir(parents=True)
                Path(d, "block/cryptography/__init__.py").write_text("raise ImportError('blocked')\n")
                env["PYTHONPATH"] = str(Path(d, "block"))
            run = subprocess.run([shutil.which("bash"), "-c", self.lib + "\nci_preflight; echo \"rc=$?\""], env=env,
                                 text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(run.stderr.strip(), "")
        return run.stdout

    def test_a_missing_tool_is_refused_and_named_with_its_item(self):
        out = self.run_preflight([t for t in ALL if t != "riscv64-unknown-elf-as"], isa="host\tseccomp tests\nx86\tvdso-only: off (x86)\n")
        self.assertIn("rc=2", out)
        self.assertIn("riscv64-unknown-elf-as", out)
        self.assertIn("fetch.py item riscv-gcc", out)
        self.assertRegex(out, r"(brew|apt-get|dnf) install .*(riscv-gnu-toolchain|gcc-riscv64)")

    def test_entropy_firmware_needs_fdtput(self):
        present = [t for t in ALL if t != "fdtput"]
        for arch, isa in (("riscv64", "rv"), ("aarch64", "arm")):
            for label in ("alone seeds the pool", "removed canary"):
                with self.subTest(arch=arch, label=label):
                    out = self.run_preflight(present, isa=f"{isa}\t{arch}: entropy firmware {label}\n")
                    self.assertIn("rc=2", out)
                    self.assertIn("fdtput", out)
                    self.assertIn("fetch.py item dtc+uboot-tools", out)
            self.assertEqual(self.run_preflight(present, isa=f"{isa}\t{arch}: entropy jitter\n").strip(), "rc=0")

    def test_signing_needs_the_cryptography_package(self):
        out = self.run_preflight(ALL, isa="x86\tvdso-only: off (x86)\n", crypto=False)
        self.assertIn("rc=2", out)
        self.assertIn("no 'cryptography' package", out)
        self.assertIn("fetch.py item python-build", out)
        self.assertNotIn("not on PATH", out)

    def test_a_lint_run_does_not_need_it(self):
        self.assertEqual(self.run_preflight(["riscv64-unknown-elf-as"], isa="any\ta lint\n", crypto=False).strip(), "rc=0")

    def test_the_full_tier_needs_every_qemu(self):
        out = self.run_preflight([t for t in ALL if t != "qemu-system-aarch64"], tier="full")
        self.assertIn("rc=2", out)
        self.assertIn("qemu-system-aarch64", out)
        self.assertIn("fetch.py item qemu", out)
        self.assertNotIn("qemu-system-x86_64 ", out)

    def test_the_console_tap_does_not_hide_a_missing_qemu(self):
        out = self.run_preflight([t for t in ALL if t != "qemu-system-x86_64"], isa="x86\tk\n", tap=["qemu-system-x86_64"])
        self.assertIn("rc=2", out)
        self.assertIn("qemu-system-x86_64", out)

    def test_a_lint_run_needs_no_qemu_and_no_disk_tools(self):
        out = self.run_preflight(["riscv64-unknown-elf-as"], isa="any\ta lint\n")
        self.assertEqual(out.strip(), "rc=0")

    def test_every_tool_present_goes_on(self):
        self.assertEqual(self.run_preflight(ALL, tier="full").strip(), "rc=0")

    def test_the_gate_runs_it_before_its_first_build(self):
        lines = (REPO / "tools/gate/ci_check.sh").read_text().splitlines()
        call = lines.index('. "$CI_GATE_SRC/ci/preflight.sh"; ci_preflight || exit 2')
        first_make = next(n for n, ln in enumerate(lines) if '"${CI_TABLE_MAKE[@]}"' in ln and not ln.lstrip().startswith("#"))
        lints = lines.index('ci_phase "setup: lints"')
        self.assertLess(call, min(first_make, lints))


if __name__ == "__main__":
    unittest.main(verbosity=2)
