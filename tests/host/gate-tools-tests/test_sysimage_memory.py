# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The verdict of `sysimage_boot_row.sh ... memory` on a made-up machine, whose kernel file says what it answers. No QEMU runs."""

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
# Free pages at the prompt, with one cat and with four.
SHARED, STATIC = [50000, 49920, 49760], [50010, 49900, 49680]
MACHINE = r'''#!/usr/bin/env python3
import json, os, sys
guest = json.load(open(sys.argv[sys.argv.index("-kernel") + 1]))
def say(text):
    os.write(1, text.replace("\n", "\r\n").encode())
free, jobs, line = iter(guest["free"]), 0, ""
say(guest["boot"] + "[compmgr] settled started=3\nazos$ ")
while c := os.read(0, 1).decode():
    say(c)
    if c != "\r":
        line += c
        continue
    say("\n")
    if line.endswith("&") and jobs < guest["jobs"]:
        jobs += 1
        say(f"[{jobs}]" + " 7" * (line.count("|") + 1) + "\n")
    if line.startswith("inspect"):
        say(f"memory/pages_free = {next(free)}\n")
    say("azos$ ")
    line = ""
'''
SEALED = "[SYSIMG] /fat/STDIMG.ELF sealed\n"


class SysimageMemory(unittest.TestCase):
    def verdict(self, shared=SHARED, static=STATIC, boots=(SEALED, ""), jobs=2, clients="STDIMG.ELF\tCAT.ELF\t61\t83\n"):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            row = shutil.copy(ROOT / "tools/gate/sysimage_boot_row.sh", d)
            (d / "qemu_a64.py").write_text(MACHINE)
            (d / "qemu_a64.py").chmod(0o755)
            for name, free, boot in (("shared", shared, boots[0]), ("static", static, boots[1])):
                (d / name).write_text(json.dumps({"free": free, "boot": boot, "jobs": jobs}))
            (d / "volume").touch()
            (d / "clients.tsv").write_text(clients)
            env = dict(os.environ, SYSIMG_LOG_DIR=f"{d}/logs", SYSIMG_CLIENTS=f"{d}/clients.tsv", SYSIMG_REST_S="0", SYSIMG_WAIT_S="20",
                       SYSIMG_STATIC=f"{d}/static {d}/volume", PATH=f"{Path(sys.executable).parent}:{os.environ['PATH']}")
            env.pop("SYSIMG_APPEND", None)
            r = subprocess.run(["bash", row, "aarch64", str(d / "shared"), str(d / "volume"), "memory"], capture_output=True, text=True,
                               env=env, timeout=240)
        return r.returncode, r.stdout

    def test_saving_is_measured(self):
        code, said = self.verdict()
        self.assertEqual(code, 0, said)
        self.assertIn("50000 49920 49760 over the images, 50010 49900 49680 static", said)
        self.assertIn("one cat takes 80 pages over the image and 110 static, four take 240 and 330;", said)
        self.assertIn("has 80 more pages free", said)

    def verdicts(self, cases):
        with ThreadPoolExecutor() as at_once:
            return list(at_once.map(lambda case: self.verdict(**case), cases))

    def test_no_saving_is_red(self):
        cases = {49670: 1, 49680: 1, 49681: 0}
        for want, (code, said) in zip(cases.values(), self.verdicts([{"shared": [50000, 49890, four]} for four in cases])):
            self.assertEqual(code, want, said)
            self.assertEqual("do not save half of the 22 pages" in said, bool(want), said)

    def test_each_system_is_what_it_is_called(self):
        bare, both = self.verdicts([{"boots": ("", "")}, {"boots": (SEALED, SEALED)}])
        self.assertEqual((bare[0], "the first system has no image of std" in bare[1]), (1, True), bare[1])
        self.assertEqual((both[0], "the second system has a shared image" in both[1]), (1, True), both[1])

    def test_no_client_is_no_measure(self):
        code, said = self.verdict(clients="SYSIMG.ELF\tCAT.ELF\t61\t83\n")
        self.assertEqual((code, "no page saved by CAT.ELF" in said), (1, True), said)


if __name__ == "__main__":
    unittest.main()
