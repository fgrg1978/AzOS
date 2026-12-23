# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The server and desktop cells the gate boots: each assembles and expands to the preset and the ISA it names, with a
native shell, and has its preset boot row; the x86_64 PCI server cell names the drivers and the ECAM its rows bind.
Run: python3 tests/host/gate-tools-tests/test_skeleton_cells.py"""
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../.."))
sys.path.insert(0, os.path.join(ROOT, "tools/lib"))
import azos_tools  # noqa: E402,F401  (tools/gate and the vendored kconfiglib)
import gate_rows  # noqa: E402

ISAS = ("riscv64", "aarch64", "x86_64")
PRESETS = {"server": "server", "desktop": "desktop"}


def expand(name_or_lines, tmp):
    """The cell as `make defconfig-<name>` leaves it: the assembled defconfig through olddefconfig."""
    lines = name_or_lines
    if isinstance(name_or_lines, str):
        lines = subprocess.run([sys.executable, "tools/build/gen_defconfigs.py", "--print", name_or_lines], cwd=ROOT,
                               capture_output=True, text=True, check=True).stdout
    else:
        lines = "\n".join(name_or_lines) + "\n"
    cfg = os.path.join(tmp, "cell.config")
    with open(cfg, "w") as fh:
        fh.write(lines)
    r = subprocess.run([sys.executable, "-m", "olddefconfig"], cwd=ROOT, env=dict(os.environ, KCONFIG_CONFIG=cfg),
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[:300]
    with open(cfg) as fh:
        return fh.read().splitlines()


class SkeletonCells(unittest.TestCase):
    def assert_native_shell(self, out):
        for sym in ("USERLAND_NATIVE", "CONSOLE_PROGRAM_SH", "USERSPACE_SH", "USERSPACE_TERMD",
                    "USERSPACE_NAMESD", "USERSPACE_TOOLBOX", "CAP_SLOT_EXT"):
            self.assertIn(f"CONFIG_{sym}=y", out)
        for sym in ("USERLAND_BOTH", "PERSONALITY_LINUX", "PERSONALITY_LINUX_RUNTIME",
                    "PERSONALITY_FOREIGN"):
            self.assertNotIn(f"CONFIG_{sym}=y", out)
        self.assertIn('CONFIG_CONSOLE_PATH="/fat/TERMD.ELF"', out)

    def test_each_cell_expands_to_its_preset_isa_and_shell(self):
        with tempfile.TemporaryDirectory() as tmp:
            for preset in PRESETS:
                for isa in ISAS:
                    with self.subTest(preset=preset, isa=isa):
                        axes = (f"CONFIG_PRESET_{preset.upper()}=y", f"CONFIG_ARCH_{isa.upper()}=y")
                        # Resolve both the bare preset and the menu's QEMU development cell.
                        bare = expand(axes, tmp)
                        self.assert_native_shell(bare)
                        name = subprocess.run(
                            [sys.executable, "tools/build/defconfig_menu.py", "--arch", isa, "--preset", preset],
                            cwd=ROOT, capture_output=True, text=True, check=True,
                        ).stdout.strip()
                        out = expand(name, tmp)
                        for want in (*axes, f"CONFIG_HWCLASS_{preset.upper()}=y", "CONFIG_BUILD_TYPE_DEV=y"):
                            self.assertIn(want, out)
                        self.assert_native_shell(out)

    def test_each_cell_has_its_preset_boot_row_and_a_status_line(self):
        man = gate_rows.read_manifest()
        with open(os.path.join(ROOT, "tools/gate/preset_boot_green.tsv")) as fh:
            status = {tuple(l.split("\t")[:3]) for l in fh if l.strip() and not l.startswith("#")}
        for preset in PRESETS:
            for isa in ISAS:
                self.assertIn(f"preset boot: {preset} {isa}", man)
                self.assertTrue({(preset, isa, "green"), (preset, isa, "experimental")} & status, f"{preset} {isa}: no status line")

    def test_the_server_pci_cell_binds_the_drivers_and_the_ecam_of_its_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = expand("server-server-x86_64-dev+qemu+linux+pci", tmp)
        for want in ("CONFIG_PRESET_SERVER=y", "CONFIG_ARCH_X86_64=y", "CONFIG_DRV_PCI=y", "CONFIG_DRV_NVME=y",
                     "CONFIG_DRV_AHCI=y", "CONFIG_X86_PCI_ECAM_BASE=0xE0000000"):
            self.assertIn(want, out)
        man = gate_rows.read_manifest()
        for key in ("x86_64: server PCI NVMe mounts FAT (microvm pcie)", "x86_64: server PCI wrong ECAM canary"):
            self.assertIn(key, man)


if __name__ == "__main__":
    unittest.main()
