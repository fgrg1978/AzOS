#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The rows that remove a package over SSH (tools/gate/rows/crypto-ota.sh, `release_ssh_row` with `package`): the disk they
boot, made with the image tools, and their verdict on a session made here. No QEMU and no SSH run.
Run: python3 tests/host/gate-tools-tests/test_package_over_ssh.py"""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools/gate"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import gate_rows  # noqa: E402
import test_package_disk as disk  # noqa: E402

FNS = gate_rows.functions((REPO / "tools/gate/rows/crypto-ota.sh").read_text())
ID = "ab" * 32
PASS = "the gate row"
# The far end of the session: a server that asks for the passphrase, and what it does wrong.
SERVER = r'''
import sys
bug, asked, line = sys.argv[1], False, ""
there = bug != "no package"
for key in iter(lambda: sys.stdin.read(1), ""):
    if key != "\r":
        line += key
        continue
    typed, line = line, ""
    if asked:
        asked = False
        if bug == "shows the passphrase":
            print(typed)
        if typed == "the gate row" or bug == "takes any":
            there = there and bug == "stays"
            print("removed: package abababababababab")
        else:
            there = there and bug != "goes untold"
            print("Wrong passphrase, or locked for a while after too many. Nothing changed")
    elif typed == "azpkg list" and there:
        print("pkg-hello                         1.0.0                     " + "ab" * 32)
    elif typed.startswith("echo "):
        print(typed[5:])
    elif typed.startswith("azpkg remove "):
        asked = True
        print("your passphrase: ")
    sys.stdout.flush()
'''


class PackageOverSsh(unittest.TestCase):
    def session(self, bug="", typed=PASS):
        """What sk_package says of a session with `typed` for the passphrase."""
        with tempfile.TemporaryDirectory() as d:
            Path(d, "server.py").write_text(SERVER)
            script = "\n".join(FNS[name][2] for name in ("sk_shown", "sk_listed", "sk_package")) + f"""
ROW_DIR={d}; SK_WHY=""; SK_LISTED=""
sleep() {{ command sleep 0.2; }}
mkfifo {d}/keys; exec 9<>{d}/keys
{sys.executable} {d}/server.py "{bug}" <{d}/keys >{d}/open.log 9>&- &
SK_OPEN=$!
sk_package "{typed}" {ID}; echo "$? $SK_WHY"
kill $SK_OPEN
"""
            run = subprocess.run(["bash", "-c", script], text=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60)
        return run.stdout.strip()

    def test_the_right_passphrase_removes_it_and_no_other(self):
        self.assertEqual(self.session(), "0")
        self.assertEqual(self.session(typed="another gate row"), "1 wrong passphrase")
        self.assertRegex(self.session("no package"), "^1 azpkg list does not show the package")
        self.assertRegex(self.session("shows the passphrase"), "^1 the session shows the passphrase")
        self.assertRegex(self.session("stays"), "^1 listed 2 times")
        for bug in ("takes any", "goes untold"):
            self.assertNotEqual(self.session(bug, "another gate row"), "1 wrong passphrase", bug)

    def test_the_disk_has_the_package_where_the_installer_stages_it(self):
        with tempfile.TemporaryDirectory() as d:
            work = Path(d)
            disk.system_volume(work / "system.img")
            (work / "config").write_text(f'CONFIG_PKG_VOLUME_PARTITION="{disk.GUID}"\nCONFIG_PKG_VOLUME_MIB=8\n')
            (work / "seed").write_bytes(bytes(range(32)))
            shutil.copyfile("/bin/echo", work / "elf")
            script = FNS["staged_package_disk"][2] + f"""
pkgup_tool() {{ {sys.executable} "$@"; }}
mcopy() {{ cp {work}/elf "${{!#}}"; }}
staged_package_disk {work}/system.img {work}/config {work} {work}/seed"""
            run = subprocess.run(["bash", "-c", script], cwd=REPO, text=True, capture_output=True, timeout=60)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            wanted = (work / "package.id").read_text().strip()
            self.assertRegex(wanted, "^[0-9a-f]{64}$")
            volume = work / "volume.img"
            volume.write_bytes(disk.partitions((work / "package-disk.img").read_bytes())[disk.GUID][1])
            listed = subprocess.run([sys.executable, "tools/image/mkazvol.py", "verify", str(volume)], cwd=REPO, text=True, capture_output=True, check=True).stdout
            self.assertRegex(listed, rf"(?m)^/{wanted[:8].upper()}\.AZP\t")


if __name__ == "__main__":
    unittest.main()
