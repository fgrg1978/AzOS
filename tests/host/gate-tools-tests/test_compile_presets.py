# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools/gate"))
import compile_plan


class CompilePresetTests(unittest.TestCase):
    def test_planned_desktop_and_server_cells_build_with_their_own_axes(self):
        cells, _, _ = compile_plan.plan(["Kconfig"], closure=set(), graph={})
        with tempfile.TemporaryDirectory() as out_root:
            # What the kernel check embeds (the Linux vDSO, the image tables) is already built here.
            for so in ("table.rs", "linux-vdso-riscv64.so", "aarch64/linux-vdso-aarch64.so", "x86_64/linux-vdso-x86_64.so"):
                Path(out_root, "build", so).parent.mkdir(parents=True, exist_ok=True)
                Path(out_root, "build", so).touch()
            for arch in ("riscv64", "aarch64", "x86_64"):
                for preset in ("desktop", "server"):
                    with self.subTest(arch=arch, preset=preset):
                        self.assertIn((arch, preset), cells)
                        run = subprocess.run(
                            ["make", "-s", "-f", "mk/vars.mk", "-f", "mk/lints.mk", "check",
                             f"ARCH={arch}", f"CHECK_PRESET={preset}", f"CHECK_TABLE_{arch}={out_root}/build/table.rs", f"CHECK_THIRD_{arch}={out_root}/build/table.rs",
                             f"AZOS_OUT={out_root}", f"PYTHON={sys.executable}", "CARGO=echo"],
                            cwd=ROOT, capture_output=True, text=True,
                        )
                        self.assertEqual(run.returncode, 0, run.stderr)
                        self.assertIn("-p azos_kernel", run.stdout)
                        config = Path(out_root, "build", f"check-{arch}-{preset}-sel.config")
                        settings = config.read_text().splitlines()
                        for axis, value in (("ARCH", arch), ("PRESET", preset), ("HWCLASS", preset)):
                            self.assertIn(f"CONFIG_{axis}_{value.upper()}=y", settings)


if __name__ == "__main__":
    unittest.main()
