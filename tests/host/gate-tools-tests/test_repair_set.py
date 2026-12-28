#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The set a recovery medium repairs a machine's own disk with (tools/sign/repair_set.py). Nothing is built: the media are
small FAT images, and the keys are made here.
Run: python3 tests/host/gate-tools-tests/test_repair_set.py"""

import hashlib
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools/sign"))
import recovery_slot  # noqa: E402
import repair_set  # noqa: E402
import sigalg  # noqa: E402
import sign_ota  # noqa: E402

RELEASE = "CONFIG_BLK_REPAIR_TARGET=y\nCONFIG_BUILD_TYPE_RELEASE=y\nCONFIG_BOARD_QEMU=y\n"
KERNEL, LOADER = b"this build's kernel" * 200, b"the application that carries it" * 300
FILES = {"CAPS.TOM": b"caps", "CAPS.SIG": b"signature", "SCHED.TOM": b"sched", "CONFIG.INI": b"config", "SH.ELF": b"shell", "CAT.ELF": b"cat",
         "HELLO.TXT": b"not a part"}


def parts(bundle):
    """{name: bytes} of a bundle, by its own table."""
    count, sig = struct.unpack_from("<HH", bundle, 20)
    at, out = 32 + 52 * count + sig, {}
    for i in range(count):
        size, name = struct.unpack_from("<I12s", bundle, 32 + 52 * i + 4)
        out[name.rstrip(b"\0").decode()] = bundle[at:at + size]
        at += size
    return out if at == len(bundle) else None


class RepairSet(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.key = sigalg.Signer(b"\x11" * 32)
        (self.work / "kernel").write_bytes(KERNEL)
        (self.work / "loader").write_bytes(LOADER)

    def medium(self, kib=512, files=None):
        path = self.work / "medium.img"
        path.write_bytes(bytes(kib * 1024))
        subprocess.run(["mkfs.fat", str(path)], check=True, capture_output=True)
        for name, data in (FILES if files is None else files).items():
            recovery_slot.put(path, (data,), (name,))
        return path

    def run_tool(self, config, medium, *more):
        (self.work / "config").write_text(config)
        r = subprocess.run([sys.executable, ROOT / "tools/sign/repair_set.py", "--kconfig", self.work / "config", "--kernel",
                            self.work / "kernel", "--loader", self.work / "loader", "--medium", medium, *more],
                           capture_output=True, text=True, check=False)
        return r.returncode, r.stdout + r.stderr

    def bundle(self, kernel=KERNEL, loader=LOADER):
        path = self.work / "set"
        path.write_bytes(repair_set.signed_here(self.medium(), kernel, loader, self.key))
        return path

    def test_the_set_is_the_mediums_system(self):
        bundle = self.bundle().read_bytes()
        held = parts(bundle)
        self.assertEqual(held.pop("KERN.SIG"), sigalg.rsig(self.key, KERNEL, 1))
        want = {n: d for n, d in FILES.items() if n != "HELLO.TXT"}
        self.assertEqual(held, {"KERN.BIN": KERNEL, "BOOTX64.EFI": LOADER, **want})
        loader = [bundle[32 + 52 * i:][:52] for i in range(len(want) + 3) if bundle[32 + 52 * i] == sign_ota.KIND_LOADER]
        self.assertEqual([e[20:] for e in loader], [hashlib.sha256(LOADER).digest()])

    def test_a_signed_set_goes_on(self):
        path = self.bundle()
        code, text = self.run_tool(RELEASE, medium := self.medium(), "--set", path)
        self.assertEqual(code, 0, text)
        self.assertEqual(repair_set.on_medium(medium, "SYSTEM.AZU"), path.read_bytes())

    def test_another_builds_set_stops(self):
        for other, why in ((dict(kernel=b"older"), "this build's kernel"), (dict(loader=b"older"), "this build's EFI application")):
            with self.subTest(why=why):
                path = self.bundle(**other)
                code, text = self.run_tool(RELEASE, medium := self.medium(), "--set", path)
                self.assertEqual((code, why in text), (1, True), text)
                self.assertIsNone(repair_set.on_medium(medium, "SYSTEM.AZU"))
        (self.work / "set").write_bytes(b"AZUM")
        self.assertIn("not a bundle", self.run_tool(RELEASE, self.medium(), "--set", self.work / "set")[1])

    def test_without_a_set_it_says_so(self):
        emulated = RELEASE.replace("RELEASE", "DEV")
        for config, files, why in ((RELEASE, None, "nobody signed a set"), (emulated, {"CONFIG.INI": b"c"}, "no signed topology"),
                                   (emulated.replace("CONFIG_BLK_REPAIR_TARGET=y\n", ""), None, "BLK_REPAIR_TARGET is off")):
            with self.subTest(why=why):
                medium = self.medium(files=files)
                recovery_slot.put(medium, (b"of an earlier build",), ("SYSTEM.AZU",))
                code, text = self.run_tool(config, medium)
                self.assertEqual((code, "repairs no disk" in text and why in text), (0, True), text)
                self.assertIsNone(repair_set.on_medium(medium, "SYSTEM.AZU"))

    def test_no_room_stops(self):
        path = self.bundle(loader=b"l" * 100_000)
        (self.work / "loader").write_bytes(b"l" * 100_000)
        code, text = self.run_tool(RELEASE, medium := self.medium(kib=64), "--set", path)
        self.assertEqual((code, "does not fit" in text), (1, True), text)
        self.assertIsNone(repair_set.on_medium(medium, "SYSTEM.AZU"))


if __name__ == "__main__":
    unittest.main()
