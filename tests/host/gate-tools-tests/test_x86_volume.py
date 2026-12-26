# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""An x86_64 volume of the gate carries the programs of its kernel's configuration (mk/vars.mk, mk/images.mk): what
`make -n` would copy, and the stamp that remakes the volume. No program is built."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools/image"))
import test_user_images as images  # noqa: E402

RISCV = "CONFIG_ARCH_RISCV64=y\nCONFIG_USERSPACE_RG=y\n"
X86 = "CONFIG_ARCH_X86_64=y\nCONFIG_USERSPACE_ACPID=y\n"
DESKTOP = "config/defconfigs/desktop-desktop-x86_64-dev+qemu+gui.config"


class X86Volume(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory(prefix="x86-volume-")
        self.addCleanup(work.cleanup)
        self.out, self.riscv, self.x86 = (os.path.join(work.name, n) for n in ("out", "riscv.config", "x86.config"))
        self.fresh = os.path.join(work.name, "fresh.config")
        Path(self.riscv).write_text(RISCV)
        Path(self.x86).write_text(X86)
        self.volume, self.stamp = f"{self.out}/build/disk-x86_64.img", f"{self.out}/build/x86_64/volume-images.on"

    def plan(self, primary, cell):
        text, err, code = images.make_n(primary, self.out, self.volume, X86_64_KCONFIG=cell)
        self.assertEqual(code, 0, err)
        return text

    def test_the_volume_has_the_programs_of_the_kernel_s_configuration(self):
        text = self.plan(self.riscv, self.x86)
        got = images.volume_images(text)
        self.assertIn("SH", got)
        self.assertIn("ACPID", got)
        self.assertNotIn("RG", got)
        self.assertIn(self.stamp, text)

    def test_an_x86_64_configuration_wins_over_its_older_expansion(self):
        got = images.volume_images(self.plan(self.x86, self.riscv))
        self.assertIn("ACPID", got)
        self.assertNotIn("RG", got)

    def test_a_configuration_the_same_make_expands_is_followed(self):
        env = dict(os.environ, KCONFIG_CONFIG=self.riscv, AZOS_OUT=self.out, X86_64_KCONFIG=self.fresh, X86_64_DEFCONFIG=DESKTOP)
        env.pop("MAKEFLAGS", None)
        r = subprocess.run(["make", "-s", self.stamp], cwd=ROOT, env=env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("ACPID", Path(self.stamp).read_text().split())


if __name__ == "__main__":
    unittest.main()
