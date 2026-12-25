# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""riscv64's two user targets (Kconfig RV_USER_LP64, RV_USER_LP64D) differ in the calling convention and
in nothing else, and each build tool takes the one its configuration names. Canary: give the second spec
another image base, or make `target_of` ignore its configuration."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools/build"))
import sdk_cargo  # noqa: E402

SOFT, HARD = "riscv64imac-unknown-azos", "riscv64gc-unknown-azos"


def spec(name):
    return json.loads((ROOT / "sdk/targets" / f"{name}.json").read_text())


class RvUserAbi(unittest.TestCase):
    def test_the_specs_differ_in_the_convention(self):
        soft, hard = spec(SOFT), spec(HARD)
        self.assertEqual((soft.pop("llvm-abiname"), hard.pop("llvm-abiname")), ("lp64", "lp64d"))
        more = set(hard.pop("features").split(",")) - set(soft.pop("features").split(","))
        self.assertEqual(more, {"+f", "+d"})
        soft.pop("metadata"), hard.pop("metadata")
        self.assertEqual(soft, hard)

    def test_the_configuration_picks_the_target(self):
        with tempfile.TemporaryDirectory() as d:
            for lines, want in [("CONFIG_RV_USER_LP64=y\n", SOFT), ("CONFIG_RV_USER_LP64D=y\n", HARD),
                                ("# CONFIG_RV_USER_LP64D is not set\n", SOFT)]:
                cfg = Path(d, "config")
                cfg.write_text("CONFIG_ARCH_RISCV64=y\n" + lines)
                self.assertEqual(sdk_cargo.target_of("riscv64", str(cfg)), want)
                self.assertEqual(sdk_cargo.target_of("aarch64", str(cfg)), "aarch64-unknown-azos")

    def test_the_makefile_reads_the_same_symbol(self):
        text = (ROOT / "mk/vars.mk").read_text()
        line = next(l for l in text.splitlines() if l.startswith("TARGET_RISCV64_USER ="))
        self.assertIn("CONFIG_RV_USER_LP64D=y", line)
        self.assertIn(HARD, line)
        # The Linux runtime shares the FP registers of the program it serves: never built with them.
        runtime = next(l for l in text.splitlines() if l.startswith("LXRT_BUILT"))
        self.assertIn("$(TARGET_RISCV64_USER_LP64)", runtime)


if __name__ == "__main__":
    unittest.main()
