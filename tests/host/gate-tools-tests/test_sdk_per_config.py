# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""mk/vars.mk SDK_DIR_<isa>: two configurations never share one SDK folder; the default keeps $AZOS_OUT/sdk/<isa>."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]


def sdk_dirs(out, *args):
    env = dict(os.environ, AZOS_OUT=out)
    env.pop("MAKEFLAGS", None)
    names = ("SDK_DIR_riscv64", "SDK_DIR_aarch64", "SDK_DIR_x86_64")
    r = subprocess.run(["make", "-s", "--no-print-directory", "-C", str(ROOT), "AZOS_OUT=" + out, *args,
                        *("print-" + n for n in names)], env=env, capture_output=True, text=True)
    if r.returncode:
        raise AssertionError(r.stdout + r.stderr)
    return dict(zip(names, r.stdout.split()))


class SdkPerConfig(unittest.TestCase):
    def test_two_configurations_never_share_an_sdk_folder(self):
        with tempfile.TemporaryDirectory() as out:
            plain = sdk_dirs(out)
            self.assertEqual(plain["SDK_DIR_x86_64"], os.path.join(out, "sdk/x86_64"))
            self.assertEqual(plain["SDK_DIR_aarch64"], os.path.join(out, "sdk/aarch64"))
            self.assertEqual(plain["SDK_DIR_riscv64"], os.path.join(out, "sdk/riscv64"))
            same = sdk_dirs(out, "X86_64_KCONFIG=%s/build/x86_64.config" % out)
            self.assertEqual(same["SDK_DIR_x86_64"], plain["SDK_DIR_x86_64"])
            a = sdk_dirs(out, "X86_64_KCONFIG=%s/build/x86_64-hotplug.config" % out,
                         "AARCH64_USER_KCONFIG=%s/build/rpi5.config" % out, "RV_USER_KCONFIG=%s/build/k1.config" % out)
            b = sdk_dirs(out, "X86_64_KCONFIG=%s/build/x86_64-rtc.config" % out)
            self.assertEqual(a["SDK_DIR_x86_64"], os.path.join(out, "sdk/x86_64-x86_64-hotplug"))
            self.assertNotEqual(a["SDK_DIR_x86_64"], b["SDK_DIR_x86_64"])
            self.assertEqual(a["SDK_DIR_aarch64"], os.path.join(out, "sdk/aarch64-rpi5"))
            self.assertEqual(a["SDK_DIR_riscv64"], os.path.join(out, "sdk/riscv64-k1"))


if __name__ == "__main__":
    unittest.main()
