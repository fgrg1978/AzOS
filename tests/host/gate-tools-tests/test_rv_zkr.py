# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Every riscv64 boot of the gate goes through tools/gate/qemu_rv.py, which gives it a Zkr hart: QEMU's
default `rv64` has none and its device tree carries only `rng-seed`, so the image would run unslid with
no CPU entropy source. Canary: start QEMU by hand in a row, or drop the merge in the launcher, and its
case fails."""
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
LAUNCHER = ROOT / "tools/gate/qemu_rv.py"
sys.path.insert(0, str(ROOT / "tools/gate"))
sys.path.insert(0, str(ROOT / "tools/lib"))
import qemu_rv  # noqa: E402
import zkr_optout_lint  # noqa: E402

GENERATED = {"tools/gate/ci_check.sh", "tools/gate/gate_tier.sh"}
NOT_AN_AZOS_BOOT = {"tools/gate/ipv6_fw_row.sh", "tools/gate/ipv6_tcp_row.sh"}


def gate_scripts():
    for pattern in ("tools/gate/**/*.sh", "tools/gate/ci/ci_check.sh.in"):
        for path in sorted(ROOT.glob(pattern)):
            rel = str(path.relative_to(ROOT))
            if rel not in GENERATED and not rel.startswith("tools/gate/netboot/"):
                yield rel, path.read_text()


class Launcher(unittest.TestCase):
    def test_a_boot_with_no_cpu_gets_the_zkr_hart(self):
        self.assertEqual(qemu_rv.arguments(["-machine", "virt", "-kernel", "k"]),
                         ["-cpu", "rv64,zkr=on", "-machine", "virt", "-kernel", "k"])

    def test_a_selected_hart_keeps_its_properties_and_gets_zkr(self):
        self.assertEqual(qemu_rv.arguments(["-cpu", "rv64,v=true,vlen=256", "-kernel", "k"]),
                         ["-cpu", "rv64,v=true,vlen=256,zkr=on", "-kernel", "k"])

    def test_the_last_cpu_is_the_one_that_counts(self):
        args = qemu_rv.arguments(["-cpu", "rv64", "-kernel", "k", "-cpu", "rv64,sstc=off"])
        self.assertEqual(args, ["-cpu", "rv64", "-kernel", "k", "-cpu", "rv64,sstc=off,zkr=on"])

    def test_a_row_that_names_zkr_keeps_its_word(self):
        self.assertEqual(qemu_rv.arguments(["-cpu", "rv64,zkr=off"]), ["-cpu", "rv64,zkr=off"])

    def test_another_model_is_left_alone(self):
        self.assertEqual(qemu_rv.arguments(["-cpu", "sifive-u54"]), ["-cpu", "sifive-u54"])

    def test_no_zkr_boots_the_stock_hart(self):
        self.assertEqual(qemu_rv.arguments(["--no-zkr", "-machine", "virt"]), ["-machine", "virt"])
        self.assertEqual(qemu_rv.arguments(["--no-zkr", "-cpu", "rv64,h=true"]), ["-cpu", "rv64,h=true"])

    def test_it_starts_the_binary_of_QEMU_with_the_arguments(self):
        with tempfile.TemporaryDirectory() as td:
            fake = Path(td) / "qemu"
            fake.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
            fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
            out = subprocess.run([sys.executable, str(LAUNCHER), "-machine", "virt"], capture_output=True,
                                 text=True, env=dict(os.environ, QEMU=str(fake))).stdout.split()
        self.assertEqual(out, ["-cpu", "rv64,zkr=on", "-machine", "virt"])


class Rows(unittest.TestCase):
    def test_no_gate_script_starts_riscv64_qemu_itself(self):
        for rel, text in gate_scripts():
            if rel in NOT_AN_AZOS_BOOT:
                continue
            with self.subTest(path=rel):
                self.assertIsNone(re.search(r'"\$QEMU" +-(?:machine|M)\b', text))
                self.assertNotRegex(text, r"(?m)^(?![^\n]*dumpdtb)[^#\n]*\bqemu-system-riscv64 +-machine")

    def test_no_gate_script_spells_the_cpu_itself(self):
        for rel, text in gate_scripts():
            with self.subTest(path=rel):
                self.assertNotIn("zkr=on", text)

    def test_the_stock_hart_is_named_and_listed(self):
        self.assertEqual(zkr_optout_lint.self_test(), [])
        self.assertEqual(zkr_optout_lint.problems(zkr_optout_lint.sources(ROOT),
                                                  (ROOT / zkr_optout_lint.LIST).read_text()), [])

    def test_the_standalone_boots_use_the_launcher(self):
        for rel in ("tools/gate/check_fast.sh", "tools/gate/kaslr_boot_row.sh", "tools/gate/sysimage_boot_row.sh",
                    "tools/gate/nvme_dma_mask_row.sh", "tools/gate/net_pair_smoke.sh"):
            with self.subTest(path=rel):
                self.assertIn("qemu_rv.py", (ROOT / rel).read_text())

    def test_the_engine_names_the_launcher(self):
        text = (ROOT / "tools/gate/ci/ci_check.sh.in").read_text()
        self.assertIn('QEMU_RV="$CI_CHECK_DIR/gate/qemu_rv.py"', text)
        self.assertRegex(text, r"(?m)^export QEMU QEMU_RV\b")


if __name__ == "__main__":
    unittest.main()
