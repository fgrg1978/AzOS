# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Exercise row preparation up to the disk copy or the first package error."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
STUBS = """
source tools/gate/ci/area/arch-aarch64.sh
source tools/gate/rows/arch-aarch64.sh
source tools/gate/rows/arch-aarch64.d/package_set.sh
source tools/gate/rows/userspace.sh
par() { :; }
bad() { echo BAD; }
python3() { echo "unexpected system python" >&2; return 1; }
a64_kbuild() { :; }
kbuild() { :; }
gate_rows_pkgup_row
gate_rows_pkgset_row
gate_rows_power_off_durable_row
"""


class BootFixtures(unittest.TestCase):
    def shell(self, work, body, *args):
        env = dict(os.environ, ROW_DIR=work, CI_LOG_DIR=work, AZOS_OUT=work,
                   KERNEL=__file__, A64_IMG=__file__, AZOS_PYTHON="")
        return subprocess.run(["bash", "-u", "-c", STUBS + body, "test", *args],
                              cwd=ROOT, env=env, capture_output=True, text=True, check=True).stdout

    def test_durable_disk_services(self):
        recipes = (ROOT / "mk/images.mk").read_text()
        with tempfile.TemporaryDirectory() as work:
            for isa in ("aarch64", "riscv64"):
                output = self.shell(work, """
fresh_disk() { echo "disk=${1##*/}"; return 1; }
power_off_durable_row "$1" pass
""", isa)
                image = output.split("disk=")[1].splitlines()[0]
                target = image.replace("aarch64", "aarch64$(AARCH64_PG_SUFFIX)")
                recipe = recipes.split(f"$(OUT_BUILD)/{target}: ")[1].split("\n\n")[0]
                for service in ("COMPMGR.ELF", "NAMESD.ELF"):
                    self.assertIn(f"::{service}\n", recipe + "\n")

    def test_package_error_survives(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            py = root / "venv/build/bin/python"
            py.parent.mkdir(parents=True)
            py.write_text('#!/bin/sh\ncase "$1" in */python_ok.py) exit 0;; esac\n'
                          'echo "fixture error in $2" >&2\nexit 1\n')
            py.chmod(0o755)
            (root / "build").mkdir()
            (root / "build/disk-aarch64-sh.img").touch()
            (root / "build/aarch64").mkdir()
            (root / "build/aarch64/hello.elf").touch()
            output = self.shell(work, """
fresh_disk() { :; }
par_shared() { :; }
make() { :; }
PRIMARY_CONFIG=stub AARCH64_CONFIG=stub pkgset_row aarch64
""")
            log_path = root / "pkgset/prepare.log"
            self.assertIn("fixture error in keygen", log_path.read_text())
            self.assertIn("azpkg.py keygen failed", output)
            output = self.shell(work, """
fresh_disk() { :; }
pkgup_volume() {
    mkdir -p "$3/p1.0.0"
    touch "$3/p1.0.0/pkghello.elf"
}
pkgset_row aarch64
""")
            log = log_path.read_text()
            for reason in ("fixture error in build", "azpkg.py build failed"):
                self.assertIn(reason, log)
                self.assertIn(reason, output)
            self.assertIn("BAD", output)


if __name__ == "__main__":
    unittest.main()
