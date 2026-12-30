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
source tools/gate/ci/area/gate-rows.sh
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
    def shell(self, work, body, *args, check=True):
        env = dict(os.environ, ROW_DIR=work, CI_LOG_DIR=work, AZOS_OUT=work,
                   KERNEL=__file__, A64_IMG=__file__, AZOS_PYTHON="")
        return subprocess.run(["bash", "-u", "-c", STUBS + body, "test", *args],
                              cwd=ROOT, env=env, capture_output=True, text=True, check=check).stdout

    def test_durable_disk_services(self):
        recipes = (ROOT / "mk/images.mk").read_text()
        with tempfile.TemporaryDirectory() as work:
            for isa in ("aarch64", "riscv64"):
                output = self.shell(work, """
row_disk() { echo "disk=${1##*/}"; return 1; }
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
            (root / "build").mkdir()  # out-dir-lint: ok (a scratch tree)
            (root / "build/aarch64").mkdir()  # out-dir-lint: ok (a scratch tree)
            (root / "build/aarch64/hello.elf").touch()  # out-dir-lint: ok (a scratch tree)
            output = self.shell(work, """
row_disk() { touch "$2"; }
par_shared() { :; }
make() { :; }
PRIMARY_CONFIG=stub AARCH64_CONFIG=stub pkgset_row aarch64
""")
            log_path = root / "pkgset/prepare.log"
            self.assertIn("fixture error in keygen", log_path.read_text())
            self.assertIn("azpkg.py keygen failed", output)
            output = self.shell(work, """
row_disk() { touch "$2"; }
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

    def package_disk(self, work, topology):
        """What `pkgup_volume` runs over a topology of `topology`: its output and the tools' calls."""
        root = Path(work)
        (root / "build/aarch64").mkdir(parents=True)  # out-dir-lint: ok (a scratch tree)
        (root / "build/aarch64/hello.elf").touch()  # out-dir-lint: ok (a scratch tree)
        (root / "w/tftp").mkdir(parents=True)
        (root / "disk.img").write_text("fat")
        (root / "topology").write_text(topology)
        return self.shell(work, """
par_shared() { :; }
make() { local a="$*"; echo "select ${a##*TOPO_SELECT=}" >&3; }
mcopy() { [ "$4" != ::CAPS.TOM ] || cp "$AZOS_OUT/topology" "$5"; }
pkgup_tool() {
    case "$*" in
        *keygen*) printf '"%064d"\\n' 0 ;;
        *" build "*) touch "$5" ;;
        *mkazvol.py*) ls "$AZOS_OUT/w/stage" >&3; touch "$3" ;;
        *make_parted_disk.py*) echo "$2 $3 $4 ${5##*/} ${6##*/} ${7##*/}" >&3; cp "$6" "$7" ;;
    esac
}
PRIMARY_CONFIG=stub AARCH64_CONFIG=stub OTAE2E_PRIV=stub PKGUP_SELECT=CONFIG_PKG_VOLUME=y \\
    pkgup_volume aarch64 "$AZOS_OUT/disk.img" "$AZOS_OUT/w" 3>&1
""", check=False)

    def test_package_disk_has_the_partition_the_topology_names(self):
        guid = "1beed051-dbe2-5de6-81a8-dea6b584104e"
        volumes = ('[volume.ext4]\npartition = "gpt:20dea7a0-c65c-537e-bd98-035a9b51b9ce"\nmount = "/ext4"\n\n'
                   f'[volume.pkg]\npartition = "gpt:{guid}"\nmount = "/pkg"\n')
        with tempfile.TemporaryDirectory() as work:
            calls = self.package_disk(work, volumes)
            self.assertEqual(calls.splitlines(), ["select CONFIG_PKG_VOLUME=y", "SOURCE.CFG",
                                                  f"--gpt --packages {guid} pkg.azvol fat.img disk.img"])
            self.assertIn("[signer.acme]", (Path(work) / "w/CAPS.TOM").read_text())
        with tempfile.TemporaryDirectory() as work:
            self.assertIn("the topology declares no package volume", self.package_disk(work, "[task.PKGD.ELF]\n"))


if __name__ == "__main__":
    unittest.main()
