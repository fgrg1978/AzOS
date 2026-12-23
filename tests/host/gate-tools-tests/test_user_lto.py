#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only

import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools/lib"))
import azos_tools  # noqa: E402,F401  (tools/lint and the vendored kconfiglib)
import user_lto_lint as lint  # noqa: E402

CASES = {
    "DRIVERS_HOT": "rng_drv",
    "NET_STACK": "ptpd",
    "HMI": "audiod",
    "OTHER": "namesd",
}


class UserLto(unittest.TestCase):
    def test_make_choices(self):
        with tempfile.TemporaryDirectory() as work:
            config = Path(work) / "test.config"
            out_root = Path(work) / "out"
            env = dict(os.environ, KCONFIG_CONFIG=str(config), CARGO_NET_OFFLINE="true")
            for isa, build, thin, shared in (
                ("riscv64", "DEV", (), False),
                ("riscv64", "DEV", tuple(CASES), False),
                ("riscv64", "DEV", tuple(CASES), True),
                ("aarch64", "RELEASE", (), False),
                ("x86_64", "RELEASE", (), False),
                *(("riscv64", "DEV", (group,), False) for group in CASES),
            ):
                with self.subTest(isa=isa, build=build, thin=thin, shared=shared):
                    config.write_text(
                        f"CONFIG_ARCH_{isa.upper()}=y\nCONFIG_BUILD_TYPE_{build}=y\n"
                        + ("CONFIG_SHARED_SYSIMAGE=y\n" if shared else "# CONFIG_SHARED_SYSIMAGE is not set\n")
                        + "".join(f"CONFIG_USER_LTO_{group}_THIN=y\n" for group in thin)
                    )
                    subprocess.run([sys.executable, "-m", "olddefconfig"], cwd=ROOT, env=env,
                                   check=True, capture_output=True, text=True)
                    subdir = "" if isa == "riscv64" else isa
                    goals = [str(out_root / "build" / subdir / f"{name}.elf") for name in CASES.values()]
                    plan = subprocess.check_output(
                        ["make", "-n", f"AZOS_OUT={out_root}", "BUILDQ=0", "LX_LINUX_RELEASE=",
                         *goals],
                        cwd=ROOT, env=env, text=True,
                    )
                    for group, name in CASES.items():
                        mode = "off"
                        if shared:
                            mode = "false"
                        elif group in thin or (build == "RELEASE" and group in ("DRIVERS_HOT", "NET_STACK")):
                            mode = "thin"
                        command = (rf"^cd userspace/(?:services|drivers)/{name} && "
                                   r"[^\n]*CARGO_PROFILE_RELEASE_LTO=(\w+)[^\n]*cargo_lto\.sh")
                        self.assertEqual(re.findall(command, plan, re.M), [mode], name)

    def test_choices_hidden_under_shared_sysimage(self):
        with tempfile.TemporaryDirectory() as work:
            config = Path(work) / "test.config"
            env = dict(os.environ, KCONFIG_CONFIG=str(config), CARGO_NET_OFFLINE="true")
            for shared in (False, True):
                config.write_text(
                    "CONFIG_ARCH_RISCV64=y\nCONFIG_BUILD_TYPE_RELEASE=y\n"
                    + ("CONFIG_SHARED_SYSIMAGE=y\n" if shared else "# CONFIG_SHARED_SYSIMAGE is not set\n")
                    + "".join(f"CONFIG_USER_LTO_{group}_THIN=y\n" for group in CASES)
                )
                subprocess.run([sys.executable, "-m", "olddefconfig"], cwd=ROOT, env=env,
                               check=True, capture_output=True, text=True)
                lines = set(config.read_text().splitlines())
                for group in CASES:
                    with self.subTest(shared=shared, group=group):
                        self.assertEqual(f"CONFIG_USER_LTO_{group}_THIN=y" in lines, not shared)
                        self.assertNotIn(f"CONFIG_USER_LTO_{group}_OFF=y", lines)

    def test_inventory_and_mutations(self):
        elfs = lint.ring3_elfs()
        table = lint.TABLE.read_text()
        self.assertEqual(list(lint.errors(table, elfs)), [])
        row = "rng_drv.elf\tdrivers-hot\n"
        self.assertIn("rng_drv.elf: missing LTO class", lint.errors(table.replace(row, ""), elfs))
        broken = table.replace(row, "rng_drv.elf\tunknown\n")
        self.assertIn("rng_drv.elf: invalid LTO class 'unknown'", lint.errors(broken, elfs))


if __name__ == "__main__":
    unittest.main()
