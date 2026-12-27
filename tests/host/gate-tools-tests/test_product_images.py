# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""`make product-images` (mk/lints.mk): the installed desktop and server systems, configured without self-tests."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]


def make(out, *args):
    env = dict(os.environ, AZOS_OUT=out)
    env.pop("AZOS_TYPECHECK", None)
    return subprocess.run(["make", "--no-print-directory", "-C", str(ROOT), *args, "AZOS_OUT=" + out,
                           "PRODUCT_CONFIG_ONLY=1"], env=env, capture_output=True, text=True)


class ProductImages(unittest.TestCase):
    def test_every_installed_system_is_configured_without_self_tests(self):
        with tempfile.TemporaryDirectory() as out:
            r = make(out, "product-images")
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("[PRODUCT] 4 systems built", r.stdout)
            for isa in ("aarch64", "x86_64"):
                for preset, sym in (("desktop-pci", "PRESET_DESKTOP"), ("server-pci", "PRESET_SERVER")):
                    cfg = Path(out, "product", "%s-%s" % (preset, isa), "product.config").read_text().splitlines()
                    self.assertIn("CONFIG_ARCH_%s=y" % isa.upper(), cfg)
                    self.assertIn("CONFIG_%s=y" % sym, cfg)
                    self.assertIn("CONFIG_DRV_PCI=y", cfg, "%s %s: an installed system is on PCI" % (preset, isa))
                    self.assertEqual("CONFIG_USERSPACE_INSTALL=y" in cfg, preset == "server-pci", "%s %s: the installer" % (preset, isa))
                    for test in ("BOOT_SELFTESTS", "KTEST"):
                        self.assertNotIn("CONFIG_%s=y" % test, cfg, "%s %s: %s on" % (preset, isa, test))

    def test_a_system_with_self_tests_is_refused(self):
        with tempfile.TemporaryDirectory() as out:
            r = make(out, "product-image", "ARCH=x86_64", "CHECK_PRESET=desktop-pci", "CHECK_APPEND=CONFIG_BOOT_SELFTESTS=y")
            self.assertNotEqual(r.returncode, 0, r.stdout)
            self.assertIn("an installed system has its self-tests on", r.stdout)
            self.assertFalse(Path(out, "product", "desktop-pci-x86_64", "product.config").exists())

    def test_a_preset_that_is_no_installed_system_is_refused(self):
        with tempfile.TemporaryDirectory() as out:
            r = make(out, "product-image", "ARCH=x86_64", "CHECK_PRESET=generic")
            self.assertNotEqual(r.returncode, 0, r.stdout)
            self.assertIn("is not an installed system", r.stdout)


if __name__ == "__main__":
    unittest.main()
