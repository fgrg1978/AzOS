# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Devices and services the ARM gate supplies to its guests."""
from pathlib import Path
import runpy
import shlex
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]


class ArmBootInputs(unittest.TestCase):
    def test_listener_has_entropy(self):
        for file, function, command in (
            ("tools/gate/rows/ipc.sh", "aarch64_ntest_row", '"$QEMU_A64"'),
            ("tools/gate/rows/userspace.sh", "aarch64_abitest_row", '"$QEMU_A64"'),
            ("tools/gate/ci/area/gate-rows.sh", "otae2e_qemu", "netargs=(-netdev"),
        ):
            with self.subTest(function=function):
                body = (ROOT / file).read_text().split("\n" + function + "() {", 1)[1].split("\n}", 1)[0]
                lines = body.replace("\\\n", " ").splitlines()
                args = next(line.lstrip() for line in lines if line.lstrip().startswith(command))
                words = shlex.split(args.rstrip(")"))
                self.assertIn(("-device", "virtio-rng-device"), list(zip(words, words[1:])))

    def test_seal_disk_services(self):
        lines = (ROOT / "mk/images.mk").read_text().splitlines()
        for arch, suffix in (("", ""), ("aarch64$(AARCH64_PG_SUFFIX)-", "_AARCH64")):
            prefix = "$(OUT_BUILD)/disk-" + arch + "captest.img: "
            entries = [line[len(prefix):] for line in lines if line.startswith(prefix)]
            files = next(e for e in entries if e.startswith("DISK_EXTRA :=")).split()[2:]
            deps = set(word for e in entries if e.startswith("$(") for word in e.split())
            for name in ("LOGD", "COMPMGR"):
                var = "$(" + name + "_ELF" + suffix + ")"
                self.assertIn(var + "=" + name + ".ELF", files)
                self.assertIn(var, deps)

    def test_withheld_rows_settle(self):
        console = """[HV] VMMD.ELF not needed: no guest is declared
[FB] no framebuffer: this start has no screen
[compmgr] AzOS component manager
[compmgr] unneeded VMMD.ELF test
[compmgr] unneeded EXT4D.ELF test
[compmgr] settled started=10 dormant=0 blocked=0 unstartable=0 of=12 unneeded=2
[CONSOLE] user shell tid=3 has the console
"""
        script = (ROOT / "tools/gate/vmmd_withhold_row.sh").read_text().split("\nfail=0\n", 1)[1]
        with tempfile.TemporaryDirectory() as work:
            log = Path(work) / "boot.log"
            for total, rc in ((12, 0), (13, 1)):
                log.write_text(console.replace("of=12", f"of={total}"))
                result = subprocess.run(["bash", "-c", 'log="$1"; defc=test; fail=0\n' + script, "_", str(log)],
                                        cwd=ROOT, capture_output=True, text=True)
                self.assertEqual(result.returncode, rc, result.stdout)

    def test_a53_pair_direction(self):
        check = runpy.run_path(str(ROOT / "tools/lint/a53_843419.py"))
        self.assertEqual(check["self_test"](), 0)


if __name__ == "__main__":
    unittest.main()
