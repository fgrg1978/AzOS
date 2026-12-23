#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The gate's cells of the three ISAs, expanded by the gate's own function, enable the same programs; an x86_64 kernel and
its volume are made from one of them; a rows run builds the pthreads program only for the rows that boot it.
Run: python3 tests/host/gate-tools-tests/test_cell_programs.py"""
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools/gate"))
import cell_programs  # noqa: E402
import gate_rows  # noqa: E402

TEMPLATE = (REPO / "tools/gate/ci/ci_check.sh.in").read_text()
CORE = (REPO / "tools/gate/ci/area/gate-core.sh").read_text()


def function(text, name):
    m = re.search(r"^( *)%s\(\) \{.*?^\1\}\n" % name, text, re.S | re.M)
    assert m, f"no {name}"
    return m[0]


def between(first, last):
    """The driver's own top-level lines, from one to another, without its #@ lines."""
    at = TEMPLATE.index(first)
    return "\n".join(x for x in TEMPLATE[at:TEMPLATE.index(last, at)].splitlines() if not x.startswith("#@")) + "\n"


def bash(script, **env):
    return subprocess.run(["bash", "-c", "set -uo pipefail\n" + script], text=True, capture_output=True, stdin=subprocess.DEVNULL,
                          env={**os.environ, "REPO_ROOT": str(REPO), "PYTHONPATH": str(REPO / "third_party/kconfiglib"), **env})


CELLS = ("".join(function(CORE, f) for f in ("gate_config", "gate_defc", "x86_cell", "ci_lx_feats", "ci_robot_feats"))
         + between("GATE_DEFC_RV=", "# A robot row is one") + between('GATE_KCONFIG_EXTRA="', "# Every other cargo call"))


class Expansion(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.env = {"AZOS_OUT": cls.tmp.name, "CI_LX_FEATS": ",lx,", "CI_ROBOT_FEATS": ",use-robot,"}
        cls.gate = bash(CELLS + 'for f in "" use-robot lx lx,use-robot; do x86_cell "$f"; done', **cls.env)

    def test_the_gate_expands_its_twelve_cells_and_they_agree(self):
        self.assertEqual(self.gate.returncode, 0, self.gate.stdout + self.gate.stderr)

    def test_an_x86_64_kernel_is_made_from_a_cell_with_what_the_gate_adds(self):
        lines = self.gate.stdout.splitlines()
        self.assertEqual(len(set(lines)), 4, self.gate.stdout + self.gate.stderr)
        for line in lines:
            for path in (w.split("=", 1)[1] for w in line.split()):
                text = Path(path).read_text()
                for wanted in ("BOOT_SELFTESTS", "BOARD_IO", "USERSPACE_ABICHILD", "USERSPACE_NTEST"):
                    self.assertIn(f"CONFIG_{wanted}=y\n", text, path)

    def test_a_cell_without_it_stops_the_gate_and_is_named(self):
        line = '    cat "${REPO_ROOT}/config/defconfigs/$1.config" >"$tmp/cell"'
        broken = CELLS.replace(line, '    local GATE_KCONFIG_EXTRA="$GATE_KCONFIG_EXTRA"\n'
                               '    case "$1" in robot*x86_64*native*) GATE_KCONFIG_EXTRA=CONFIG_BOOT_SELFTESTS=y ;; esac\n' + line)
        self.assertNotEqual(broken, CELLS)
        with tempfile.TemporaryDirectory() as d:
            run = bash(broken, **{**self.env, "AZOS_OUT": d})
        self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
        self.assertRegex(run.stdout, r"robot-sbc-x86_64\S+: CONFIG_USERSPACE_ABICHILD is on, but not on x86_64")
        self.assertNotRegex(run.stdout, r"generic-sbc-x86_64\S+: CONFIG_")


class Programs(unittest.TestCase):
    def problems(self, extra="CONFIG_BOARD_IO=y\nCONFIG_USERSPACE_A=y", **isas):
        rtc = "CONFIG_USERSPACE_RTCDRV=y\nCONFIG_DRV_RTC_PLACEMENT_RING3=y\n"
        hid = "CONFIG_USERSPACE_HIDDRV=y\nCONFIG_DRV_USB_HID_PLACEMENT_RING3=y\n"
        extra += "\nCONFIG_DRV_RTC_PLACEMENT_RING3=y\nCONFIG_DRV_USB_HID_PLACEMENT_RING3=y"
        texts = {i: f"CONFIG_ARCH_{i.upper()}=y\nCONFIG_BOARD_IO=y\nCONFIG_USERSPACE_A=y\n" + (hid if i == "x86_64" else rtc)
                 for i in cell_programs.ISAS}
        for isa, change in isas.items():
            texts[isa] = change(texts[isa])
        return cell_programs.problems([("cell", texts)], extra)

    def test_equal_columns_pass_with_the_listed_differences(self):
        self.assertEqual(self.problems(), [])

    def test_a_program_or_an_added_line_one_column_lacks_is_named(self):
        for symbol in ("USERSPACE_A", "BOARD_IO"):
            out = self.problems(aarch64=lambda t, s=symbol: t.replace(f"CONFIG_{s}=y", f"# CONFIG_{s} is not set"))
            self.assertEqual(out, [f"cell: CONFIG_{symbol} is on, but not on aarch64"])

    def test_a_listed_difference_on_another_isa_or_gone_is_refused(self):
        out = self.problems(riscv64=lambda t: t.replace("CONFIG_USERSPACE_RTCDRV=y\n", ""))
        self.assertIn("cell: CONFIG_USERSPACE_RTCDRV is on, but not on riscv64, x86_64", out)
        out = self.problems(x86_64=lambda t: t + "CONFIG_USERSPACE_RTCDRV=y\n")
        self.assertEqual(out, ["ONLY lists USERSPACE_RTCDRV, which no cell shows"])

    def test_a_swapped_configuration_and_an_empty_request_are_refused(self):
        self.assertIn("cell: the x86_64 configuration is of another ISA", self.problems(x86_64=lambda t: t.replace("X86_64", "RISCV64")))
        self.assertIn("GATE_KCONFIG_EXTRA asks for no program", self.problems(extra="CONFIG_BOARD_IO=y"))


class Volumes(unittest.TestCase):
    LIB = function(CORE, "gate_defc") + function(CORE, "x86_cell") + function((REPO / "tools/gate/ci/disk.sh").read_text(), "volume_cell") + """
ci_lx_feats() { return 1; }; ci_robot_feats() { return 1; }
"""

    def words(self, *made):
        return bash(self.LIB + "volume_cell " + " ".join(made), AZOS_OUT="/o", GATE_CELLS="/c", GATE_DEFC_X86="cell").stdout.strip()

    def test_an_x86_64_volume_is_made_from_the_cell_unless_the_call_names_one(self):
        cell = "X86_64_DEFCONFIG=/c/cell.config X86_64_KCONFIG=/o/build/x86_64-cell.config"  # out-dir-lint: ok (a string)
        self.assertEqual(self.words("/o/build/disk-x86_64-abitest.img"), cell)
        self.assertEqual(self.words("/o/build/disk-x86_64.img", "X86_64_DEFCONFIG=own"), "")
        self.assertEqual(self.words("/o/build/disk-aarch64-sh.img"), "")

    def test_no_row_makes_one_or_a_kernel_from_another_configuration(self):
        twins = {"x86_ktest_row_cfgline", "x86_ktest_row_hotplug", "x86_ktest_rtc_row", "x86_ktest_hold_row", "x86_ktest_row_nodur"}
        raw = re.compile(r'config/defconfigs/"?(?:\$\{?GATE_\w*DEFC_X86|\$\(gate_defc x86|\$def\.)')
        volume = re.compile(r'\bmake\s+(?:-s\s+)?(?:"?\$AZOS_OUT/build/disk-x86_64|"\$1" \|\|)')
        for path in [*sorted((REPO / "tools/gate/rows").rglob("*.sh")), *sorted((REPO / "tools/gate/ci").rglob("*.sh")),
                     REPO / "tools/gate/ci/ci_check.sh.in"]:
            name = ""
            for n, line in enumerate(path.read_text().splitlines(), 1):
                name = (re.match(r"\s*(\w+)\(\) *\{", line) or [0, name])[1]
                if line.lstrip().startswith("#"):
                    continue
                self.assertFalse(raw.search(line) and name not in twins, f"{path}:{n}: without what the gate adds: {line.strip()}")
                self.assertFalse(volume.search(re.sub(r'echo "[^"]*"|why="[^"]*"', "", line)) and not re.search(r"x86_cell|\$kargs|X86_64_DEFCONFIG|xcell", line),
                                 f"{path}:{n}: from make's default: {line.strip()}")


class Threads(unittest.TestCase):
    def test_only_the_rows_that_boot_the_pthreads_volume_ask_for_the_program(self):
        rows = (REPO / "tools/gate/rows/userspace.sh").read_text()
        boots = {f"{n} ({isa})" for n in re.findall(r'USH_DISK=lxthr .*?ushell_row "(linux: [^"]*) \(\$ush_isa\)"', rows)
                 for isa in ("rv", "arm")}
        self.assertGreater(len(boots), 10)
        regex = re.search(r"LX_THREADS_RE='([^']*)'", TEMPLATE)[1]
        for isa in ("rv", "arm"):
            asked = {key for key in gate_rows.read_manifest() if re.search(regex + r" \(%s\)$" % isa, key)}
            self.assertEqual(asked, {b for b in boots if b.endswith(f"({isa})")})


if __name__ == "__main__":
    unittest.main()
