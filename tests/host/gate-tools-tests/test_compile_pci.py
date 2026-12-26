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


class CompilePciTests(unittest.TestCase):
    def test_hwbus_change_checks_pci_boot_selftests_with_native_iommu(self):
        crate = "crates/drivers/hwbus"
        cells, _, _ = compile_plan.plan([f"{crate}/src/lib.rs"], closure={crate}, graph={})
        backends = {
            "riscv64": {"iommu-riscv", "iommu-virtio"},
            "aarch64": {"iommu-smmuv3", "iommu-virtio"},
            "x86_64": {"iommu-vtd", "iommu-amdvi"},
        }
        with tempfile.TemporaryDirectory() as out_root:
            # What the kernel check embeds (the Linux vDSO, the image tables) is already built here.
            for so in ("table.rs", "linux-vdso-riscv64.so", "aarch64/linux-vdso-aarch64.so", "x86_64/linux-vdso-x86_64.so"):
                Path(out_root, "build", so).parent.mkdir(parents=True, exist_ok=True)
                Path(out_root, "build", so).touch()
            for isa, expected in backends.items():
                with self.subTest(isa=isa):
                    self.assertIn((isa, "pci-selftests"), cells)
                    run = subprocess.run(
                        ["make", "-s", "-f", "mk/vars.mk", "-f", "mk/lints.mk", "check",
                         f"ARCH={isa}", "CHECK_PRESET=pci-selftests", "CHECK_PROFILE=validate",
                         f"CHECK_TABLE_{isa}={out_root}/build/table.rs", f"CHECK_THIRD_{isa}={out_root}/build/table.rs", f"AZOS_OUT={out_root}", f"PYTHON={sys.executable}",
                         "CARGO=echo"],
                        cwd=ROOT, capture_output=True, text=True, check=True,
                    )
                    args = next(line.split() for line in run.stdout.splitlines() if line.startswith("check "))
                    self.assertEqual(args[args.index("-p") + 1], "azos_kernel")
                    features = set(args[args.index("--features") + 1].split(","))
                    self.assertTrue({"pci", "boot-selftests"} <= features)
                    self.assertEqual({f for f in features if f.startswith("iommu-")}, expected)


if __name__ == "__main__":
    unittest.main()
