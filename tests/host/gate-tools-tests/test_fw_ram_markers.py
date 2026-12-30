#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The raspi3b rows expect the RAM line the kernel prints for the Kconfig ceiling
FW_MEM_CEILING_MIB, not a literal.  Run: python3 tests/host/gate-tools-tests/test_fw_ram_markers.py"""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools/lib"))
import azos_tools  # noqa: E402
import gate_rows  # noqa: E402


class FwRamMarkers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.functions = gate_rows.functions(azos_tools.gate_text(REPO))
        cls.lib = 'qgrep() { local rc; grep "$@"; rc=$?; cat >/dev/null; return "$rc"; }\n' + "\n".join(cls.functions[name][2] for name in ("kconf_val", "fw_ram_markers", "ram_sweep_log"))

    def markers(self, config_lines, base, mib):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / ".config"
            cfg.write_text("".join(line + "\n" for line in config_lines))
            run = subprocess.run(["bash", "-c", f'{self.lib}\nfw_ram_markers "$1" "$2" "$3"', "x", str(cfg), str(base), str(mib)],
                                 text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        return run.returncode, run.stdout.splitlines()

    def test_ceiling_cuts_the_claim(self):
        rc, lines = self.markers(["CONFIG_FW_MEM_CEILING_MIB=0256"], 0, 960)
        self.assertEqual(rc, 0)
        self.assertEqual(lines, ["[MM] firmware RAM 0x0 + 960 MiB cut to the ceiling of 256 MiB (FW_MEM_CEILING_MIB)",
                                 "[MM] RAM detected via DTB: 0x0 - 0x10000000 (256 MiB)"])

    def test_no_ceiling_keeps_the_claim(self):
        rc, lines = self.markers(["CONFIG_FW_MEM_CEILING_MIB=0"], 0, 960)
        self.assertEqual(rc, 0)
        self.assertEqual(lines, ["[MM] RAM detected via DTB: 0x0 - 0x3c000000 (960 MiB)"])

    def test_ceiling_above_the_claim_keeps_it(self):
        rc, lines = self.markers(["CONFIG_FW_MEM_CEILING_MIB=2048"], 0x40000000, 512)
        self.assertEqual(rc, 0)
        self.assertEqual(lines, ["[MM] RAM detected via DTB: 0x40000000 - 0x60000000 (512 MiB)"])

    def test_a_config_without_the_symbol_is_refused(self):
        for line in ("CONFIG_RAM_SIZE=256", "# CONFIG_FW_MEM_CEILING_MIB is not set"):
            with self.subTest(line=line):
                rc, lines = self.markers([line], 0, 960)
                self.assertNotEqual(rc, 0)
                self.assertEqual(lines, [])

    def sweep(self, lines, markers, mib=128, shift=12, refusal=""):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "boot.log"
            log.write_text("\n".join(lines) + "\n")
            run = subprocess.run(["bash", "-c", f'set -uo pipefail\n{self.lib}\nram_sweep_log "$1" "$2" "$3" "$4" "$5"',
                                  "x", str(log), "\n".join(markers), str(mib), str(shift), refusal],
                                 capture_output=True, text=True)
        return run.returncode

    def test_ram_sweep_checks_totals(self):
        markers = ["[MM] firmware RAM 0x80000000 + 6144 MiB cut to the ceiling of 128 MiB (FW_MEM_CEILING_MIB)",
                   "[MM] RAM detected via DTB: 0x80000000 - 0x88000000 (128 MiB)"]
        pmm = "[MM] PMM: 32768 total pages, 30000 free, 2768 used, 128 MiB of RAM, 1024 KiB of frame descriptors"
        self.assertEqual(self.sweep([*markers, pmm, "azos$ "], markers), 0)
        for lines in ([markers[1], pmm, "azos$ "], [*markers, pmm],
                      [*markers, pmm.replace("32768", "32767").replace("2768", "2767"), "azos$ "],
                      [*markers, pmm.replace("2768", "2767"), "azos$ "],
                      [*markers, pmm.replace("128 MiB", "127 MiB"), "azos$ "],
                      [*markers, pmm, "azos$ ", "[FATAL] fault"]):
            with self.subTest(lines=lines):
                self.assertNotEqual(self.sweep(lines, markers), 0)

    def test_ram_sweep_checks_refusal(self):
        markers = ["[MM] RAM detected via DTB: 0x80000000 - 0x87f00000 (127 MiB)"]
        refusal = "[MM] boot refused: 127 MiB RAM below minimum 128 MiB (BOOT_MIN_RAM_MIB)"
        self.assertEqual(self.sweep([*markers, refusal], markers, 127, refusal=refusal), 0)
        for lines in ([*markers], [*markers, refusal, "azos$ "],
                      [*markers, refusal, "[FATAL] fault"]):
            with self.subTest(lines=lines):
                self.assertNotEqual(self.sweep(lines, markers, 127, refusal=refusal), 0)

    def test_raspi3b_row_derives_its_ram_line(self):
        row = self.functions["raspi3b_row"][2]
        self.assertIn("fw_ram_markers", row)
        self.assertNotRegex(row, r"RAM detected via DTB: 0x")


if __name__ == "__main__":
    unittest.main()
