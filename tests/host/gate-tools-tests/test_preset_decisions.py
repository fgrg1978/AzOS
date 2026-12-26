#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The owner's preset decisions as the Kconfig tree expands them (tools/lint/check_presets.py rules): the PC presets'
disks and IOMMU, and the robot's posture by build type. Nothing is built.
Run: python3 tests/host/gate-tools-tests/test_preset_decisions.py"""
import os
from pathlib import Path
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools/lint"))
import check_presets as cp  # noqa: E402
import kconfig_posture as kp  # noqa: E402

ARCHS = ("CONFIG_ARCH_RISCV64", "CONFIG_ARCH_AARCH64", "CONFIG_ARCH_X86_64")


class PresetDecisions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from kconfiglib import Kconfig
        cls.cwd = os.getcwd()
        os.chdir(REPO)
        cls.kconf = Kconfig("Kconfig", warn_to_stderr=False)
        cls.td = tempfile.TemporaryDirectory()

    @classmethod
    def tearDownClass(cls):
        cls.td.cleanup()
        os.chdir(cls.cwd)

    def expand(self, *lines):
        cp._expand(self.kconf, os.path.join(self.td.name, "t.config"), list(lines))
        return self.kconf

    def test_pc_presets_see_their_disks_behind_the_iommu(self):
        for arch in ARCHS:
            for preset in cp.PC_PRESETS:
                with self.subTest(arch=arch, preset=preset):
                    self.assertEqual(cp.pc_disk_violations(self.expand(f"CONFIG_{preset}=y", f"{arch}=y"), preset, arch), [])
            k = self.expand("CONFIG_PRESET_ROBOT=y", f"{arch}=y")
            self.assertEqual(k.syms["DMA_MASTER_NEEDS_IOMMU"].str_value, "n", arch)
            k = self.expand("CONFIG_PRESET_DESKTOP=y", f"{arch}=y", f"# CONFIG_{cp.PC_UNITS[arch][0]} is not set")
            self.assertEqual(k.syms["DMA_MASTER_NEEDS_IOMMU"].str_value, "y", "without its unit's driver the refusal stays")
            k = self.expand("CONFIG_PRESET_DESKTOP=y", f"{arch}=y", "# CONFIG_DRV_AHCI is not set")
            self.assertIn("DRV_AHCI is n, a PC preset wants y", cp.pc_disk_violations(k, "PRESET_DESKTOP", arch))
            k = self.expand("CONFIG_PRESET_SERVER=y", f"{arch}=y", "# CONFIG_USB_XHCI is not set")
            self.assertIn("USB_XHCI is n, a PC preset wants y", cp.pc_disk_violations(k, "PRESET_SERVER", arch))

    def test_a_board_with_no_iommu_for_pcie_sees_its_disk(self):
        for arch, board in (("CONFIG_ARCH_AARCH64", "BOARD_RPI5"), ("CONFIG_ARCH_RISCV64", "BOARD_VF2")):
            k = self.expand("CONFIG_PRESET_DESKTOP=y", f"{arch}=y", f"CONFIG_{board}=y")
            self.assertEqual([k.syms[s].str_value for s in (board, "DRV_NVME", "DMA_MASTER_NEEDS_IOMMU")], ["y", "y", "n"])

    def test_the_drivers_of_a_board_alone_keep_the_refusal(self):
        lines = ("CONFIG_PRESET_SERVER=y", "CONFIG_ARCH_RISCV64=y", "CONFIG_SOC_STARFIVE=y")
        for hand, want in (((), ["y", "y", "n"]), (("# CONFIG_DMA_MASTER_NEEDS_IOMMU is not set",), ["y", "n", "y"])):
            k = self.expand(*lines, *hand)
            names = ("SOC_STARFIVE", "DMA_MASTER_NEEDS_IOMMU", "SECURITY_WEAKER_DMA_MASTER_NEEDS_IOMMU")
            self.assertEqual([k.syms[s].str_value for s in names], want, "off by hand it is named at boot")

    def test_firmware_refuses_a_usb_device_no_row_names(self):
        for arch in ARCHS:
            for preset, want in (("FIRMWARE", "n"), ("GATEWAY", "y")):
                lines = (f"CONFIG_PRESET_{preset}=y", f"{arch}=y", "CONFIG_HWCLASS_SBC=y", "CONFIG_DRV_PCI=y", "CONFIG_USB_XHCI=y")
                k = self.expand(*lines)
                got = [k.syms[s].str_value for s in ("SECURITY_HARDENED", "USB_HOST", "USB_HID_CONFIRM", "USB_APPROVE")]
                self.assertEqual(got, ["y", "y", "y", want], (arch, preset))
                self.assertEqual(self.expand(*lines, "CONFIG_USB_APPROVE=y").syms["USB_APPROVE"].str_value, "y", "by hand it is offered")

    def test_a_certifiable_image_is_not_called_weaker(self):
        for arch in ARCHS:
            k = self.expand("CONFIG_PRESET_GENERIC=y", f"{arch}=y", "CONFIG_BOARD_GENERIC=y", "CONFIG_BUILD_TYPE_CERTIFIABLE=y")
            self.assertEqual([k.syms[s].str_value for s in ("BUILD_TYPE_CERTIFIABLE", "ALLOC_RANDOM", "SECURITY_WEAKER_ALLOC_RANDOM")], ["y", "n", "n"], arch)
            k = self.expand("CONFIG_PRESET_GENERIC=y", f"{arch}=y", "# CONFIG_ALLOC_RANDOM is not set")
            self.assertEqual(k.syms["SECURITY_WEAKER_ALLOC_RANDOM"].str_value, "y", "off by hand in another build it is named")

    def test_the_posture_lint_expands_the_certifiable_build(self):
        table = kp.read_table(str(REPO))
        ex = kp.Expander(str(REPO), self.td.name)
        self.assertEqual(kp.check_certifiable(ex, table), [])
        name = kp.WEAKER + "ALLOC_RANDOM"
        ex.kconf.syms[name].defaults = [(ex.kconf.y, ex.kconf.y)]
        self.assertTrue(any("ALLOC_RANDOM is named as weaker" in e for e in kp.check_certifiable(ex, table)))

    def test_a_released_robot_is_hardened_and_its_qemu_cells_general(self):
        for arch in ARCHS:
            for build, dev, want in (("RELEASE", False, "y"), ("CERTIFIABLE", False, "y"), ("DEV", True, "n")):
                with self.subTest(arch=arch, build=build):
                    k = self.expand("CONFIG_PRESET_ROBOT=y", f"{arch}=y", f"CONFIG_BUILD_TYPE_{build}=y")
                    self.assertEqual(k.syms["SECURITY_HARDENED"].str_value, want)
                    self.assertEqual(cp.security_violations(k, "PRESET_ROBOT", dev), [])
            k = self.expand("CONFIG_PRESET_ROBOT=y", f"{arch}=y", "CONFIG_BUILD_TYPE_RELEASE=y", "CONFIG_SECURITY_GENERAL=y")
            self.assertEqual(k.syms["SECURITY_GENERAL"].str_value, "y", "a posture set by hand wins")
            self.assertEqual(cp.security_violations(k, "PRESET_ROBOT", False), ["SECURITY is ['GENERAL'], the decision is HARDENED"])

    def test_ia_is_the_desktop_plus_accelerators(self):
        met = set()
        for arch in ARCHS:
            for build in ("DEV", "RELEASE"):
                with self.subTest(arch=arch, build=build):
                    desktop = cp._values(self.expand("CONFIG_PRESET_DESKTOP=y", f"{arch}=y", f"CONFIG_BUILD_TYPE_{build}=y"))
                    ia = cp._values(self.expand("CONFIG_PRESET_IA=y", f"{arch}=y", f"CONFIG_BUILD_TYPE_{build}=y"))
                    bad, hit = cp.ia_desktop_differences(desktop, ia)
                    self.assertEqual(bad, [])
                    met |= hit
                    self.assertEqual((ia["USE_DESKTOP"], ia["ACCEL"], desktop["ACCEL"]), ("y", "y", "n"))
                    for sym in ("SYSTEM_SUSPEND", "THERMAL", "MM_RECLAIM_COMPRESS", "AUDIOD", "SAFE_MODE_SET_SIGNED_MINIMAL"):
                        self.assertEqual(ia[sym], desktop[sym], sym)
        self.assertEqual(met, set(cp.IA_ALLOWED), "every allowed difference is met")

    def test_the_laptop_is_the_desktop_on_a_battery(self):
        met = set()
        for arch in ARCHS:
            for build in ("DEV", "RELEASE"):
                with self.subTest(arch=arch, build=build):
                    desktop = cp._values(self.expand("CONFIG_PRESET_DESKTOP=y", f"{arch}=y", f"CONFIG_BUILD_TYPE_{build}=y"))
                    laptop = cp._values(self.expand("CONFIG_PRESET_LAPTOP=y", f"{arch}=y", f"CONFIG_BUILD_TYPE_{build}=y"))
                    bad, hit = cp.desktop_differences(desktop, laptop, cp.LAPTOP_ALLOWED, "laptop")
                    self.assertEqual(bad, [])
                    met |= hit
                    self.assertEqual(cp.laptop_violations(laptop, arch), [])
                    self.assertEqual((laptop["USE_DESKTOP"], laptop["HWCLASS_DESKTOP"], laptop["SECURITY_HARDENED"]),
                                     ("y", "y", "y"))
                    self.assertEqual((desktop["USB_AUTOSUSPEND_MS"], laptop["USB_AUTOSUSPEND_MS"]), ("0", "2000"))
                    self.assertIn("THERMAL is n, a laptop wants y", cp.laptop_violations(dict(laptop, THERMAL="n"), arch))
            self.assertEqual(cp.pc_disk_violations(self.expand("CONFIG_PRESET_LAPTOP=y", f"{arch}=y"), "PRESET_LAPTOP", arch), [])
        self.assertEqual(met, set(cp.LAPTOP_ALLOWED), "every allowed difference is met")
        self.assertIn("X86_ACPI_SERVICE is absent, a laptop wants y",
                      cp.laptop_violations({s: "y" for s in cp.LAPTOP_ON} | {"USB_AUTOSUSPEND_MS": "2000"}, "CONFIG_ARCH_X86_64"))

    def test_a_desktop_has_the_screen_the_firmware_leaves_on(self):
        names = ("FB_GENERIC", "HMI_TRUSTED_PLANE", "FB_CONSOLE", "FB_PANIC_SCREEN", "INPUTD", "COMPOSITOR")
        for arch in ARCHS:
            for preset, want in (("DESKTOP", "yynnnn"), ("LAPTOP", "yynnnn"), ("IA", "yynnnn"), ("SERVER", "nnnnnn"), ("ROBOT", "nnnnnn")):
                lines = (f"CONFIG_PRESET_{preset}=y", f"{arch}=y")
                for hand, got in (((), want), (("# CONFIG_FB_GENERIC is not set",), "nnnnnn")):
                    with self.subTest(arch=arch, preset=preset, hand=hand):
                        k = self.expand(*lines, *hand)
                        self.assertEqual("".join(k.syms[s].str_value for s in names), got)
            k = self.expand("CONFIG_PRESET_DESKTOP=y", f"{arch}=y", "CONFIG_HWCLASS_EMBEDDED=y")
            self.assertEqual([k.syms[s].str_value for s in ("HWCLASS_EMBEDDED", "FB_GENERIC")], ["y", "n"], "a small board names its drivers")

    def test_every_preset_has_a_posture_decision(self):
        self.assertEqual(sorted(cp.SECURITY_DECISION), sorted(cp.presets(self.kconf)))


if __name__ == "__main__":
    unittest.main()
