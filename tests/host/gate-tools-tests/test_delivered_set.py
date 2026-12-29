#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The signed system set of a delivered image (tools/sign/delivered_set.py). Nothing is built: the volumes are small FAT images,
and the keys are made here.
Run: python3 tests/host/gate-tools-tests/test_delivered_set.py"""

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools/sign"))
import delivered_set  # noqa: E402
import recovery_slot  # noqa: E402
import repair_set  # noqa: E402
from repair_set import on_medium  # noqa: E402
import sigalg  # noqa: E402
import sign_ota  # noqa: E402

RELEASE = "CONFIG_SECURE_BOOT_ENFORCED=y\nCONFIG_BOOT_SLOTS=y\nCONFIG_BUILD_TYPE_RELEASE=y\nCONFIG_BOARD_QEMU=y\nCONFIG_OTA_PLATFORM=0\n"
EMULATED = RELEASE.replace("RELEASE", "DEV") + "CONFIG_X86_BOOT_EFI=y\n"
KERNEL = b"this build's kernel" * 200
RECORD = b"format=1\nfactory=1\nactive_slot=a\nboot_count=0\nlast_good=a\nfw_version_a=0\n"
SYSTEM = {"CAPS.TOM": b"caps", "CAPS.SIG": b"signature", "SCHED.TOM": b"sched", "CONFIG.INI": b"config", "SH.ELF": b"shell", "CAT.ELF": b"cat"}
FILES = {**SYSTEM, "HELLO.TXT": b"not a part", "BOOTMETA": RECORD, "KERN_A.BIN": KERNEL}


class DeliveredSet(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.key = sigalg.Signer(b"\x11" * 32)
        (self.work / "pub").write_bytes(self.key.public)
        (self.work / "kernel").write_bytes(KERNEL)
        self.number = 0

    def medium(self, kib=512, **files):
        self.number += 1
        path = self.work / f"volume{self.number}.img"
        path.write_bytes(bytes(kib * 1024))
        subprocess.run(["mkfs.fat", str(path)], check=True, capture_output=True)
        for name, data in {**FILES, **files}.items():
            if data is not None:
                recovery_slot.put(path, (data,), (name,))
        return path

    def run_tool(self, config, medium, *more):
        (self.work / "config").write_text(config)
        r = subprocess.run([sys.executable, ROOT / "tools/sign/delivered_set.py", "--kconfig", self.work / "config", "--kernel",
                            self.work / "kernel", "--medium", medium, "--pub", self.work / "pub", "--request", self.work / "to-sign", *more],
                           capture_output=True, text=True, check=False)
        return r.returncode, r.stdout + r.stderr

    def bundle(self, key=None, kernel=KERNEL, epoch=4, platform="qemu", change=None):
        parts = {"KERN.BIN": kernel, "KERN.SIG": sigalg.rsig(self.key, kernel, 1), **SYSTEM, **(change or {})}
        kinds = {"KERN.BIN": sign_ota.KIND_KERNEL, "KERN.SIG": sign_ota.KIND_KERNEL_SIG, "CONFIG.INI": sign_ota.KIND_CONFIG}
        listed = [(kinds.get(n, sign_ota.KIND_IMAGE if n.endswith(".ELF") else sign_ota.KIND_TOPOLOGY), n, d) for n, d in parts.items()]
        path = self.work / "set"
        path.write_bytes(sign_ota.build_bundle(key or self.key, epoch, 1, sign_ota.PLATFORMS[platform], listed, 1000, 2000))
        return "--set", path

    def held(self, medium):
        """What slot A's set holds, by its manifest, each file read from the volume."""
        manifest = on_medium(medium, f"{recovery_slot.SET_DIR}/UPDATE.MAN")
        if manifest is None:
            return None
        count = manifest[20]
        names = [manifest[32 + 52 * i + 8:][:12].rstrip(b"\0").decode() for i in range(count)]
        files = {n: on_medium(medium, f"{recovery_slot.SET_DIR}/{n}") for n in names}
        repair_set.parts_of(manifest + b"".join(files[n] for n in names))
        return files

    def without_set(self, medium, record=RECORD):
        self.assertIsNone(self.held(medium))
        self.assertIsNone(on_medium(medium, f"{recovery_slot.SET_DIR}/CAPS.TOM"))
        self.assertEqual(on_medium(medium, "BOOTMETA"), record)

    def test_emulated_image_carries_its_set(self):
        for epoch in (1, 9):
            with self.subTest(epoch=epoch):
                code, text = self.run_tool(EMULATED, medium := self.medium(), "--epoch", str(epoch))
                self.assertEqual((code, "signed with the TEST key: a development image" in text), (0, True), text)
                held = self.held(medium)
                self.assertTrue(held.pop("KERN.SIG"))
                self.assertEqual(held, {"KERN.BIN": KERNEL, **SYSTEM})
                self.assertEqual(on_medium(medium, "BOOTMETA"), RECORD + b"sec_epoch_a=%d\n" % epoch)

    def test_signed_set_goes_on(self):
        code, text = self.run_tool(RELEASE, medium := self.medium(**{"KERN_A.BIN": None}), *self.bundle())
        self.assertEqual(code, 0, text)
        held = self.held(medium)
        self.assertEqual(on_medium(medium, "BOOTMETA"), RECORD + b"sec_epoch_a=4\n")
        self.assertEqual((on_medium(medium, "KERN_A.BIN"), on_medium(medium, "KERN_A.SIG")), (KERNEL, held["KERN.SIG"]))

    def test_unsigned_release_leaves_the_files(self):
        code, text = self.run_tool(RELEASE, medium := self.medium(**{"PKG.OLD": b"x"}))
        self.assertEqual((code, "carries no signed system set: nobody signed one" in text), (0, True), text)
        self.assertEqual({p.name: p.read_bytes() for p in (self.work / "to-sign").iterdir()}, {"KERN.BIN": KERNEL, **SYSTEM})
        self.without_set(medium)

    def test_other_builds_carry_none(self):
        started = RECORD.replace(b"factory=1\n", b"")
        for config, files, why in (
                (EMULATED.replace("CONFIG_SECURE_BOOT_ENFORCED=y\n", ""), {}, "enforces no signatures"),
                (EMULATED.replace("CONFIG_BOOT_SLOTS=y\n", ""), {}, "enforces no signatures"),
                (EMULATED.replace("CONFIG_X86_BOOT_EFI=y\n", ""), {}, "holds a stand-in"),
                (EMULATED, {"CAPS.SIG": None}, "no signed topology"),
                (EMULATED, {"BOOTMETA": started}, "not a new volume"),
                (EMULATED, {"BOOTMETA.B": started}, "not a new volume")):
            with self.subTest(why=why):
                medium = self.medium(**files)
                before = medium.read_bytes()
                code, text = self.run_tool(config, medium)
                self.assertEqual((code, "carries no signed system set" in text and why in text), (0, True), text)
                self.assertEqual(medium.read_bytes(), before)
                self.assertEqual(self.run_tool(config, medium, *self.bundle())[0], 1)

    def test_a_refused_set_stops(self):
        for made, why in ((dict(key=sigalg.Signer(b"\x22" * 32)), "did not sign it"),
                          (dict(platform="vf2"), "another platform"), (dict(epoch=0), "its epoch is 0"),
                          (dict(kernel=b"older"), "not of this system: KERN.BIN"),
                          (dict(change={"SH.ELF": b"older", "MORE.ELF": b"x"}), "not of this system: MORE.ELF SH.ELF")):
            with self.subTest(why=why):
                code, text = self.run_tool(RELEASE, medium := self.medium(), *self.bundle(**made))
                self.assertEqual((code, why in text), (1, True), text)
                self.without_set(medium)
        path = self.bundle()[1]
        whole = path.read_bytes()
        for bad in (whole[:-1], whole[:-1] + b"?", whole[:40], b"AZUM"):
            path.write_bytes(bad)
            self.assertIn("not a bundle", self.run_tool(RELEASE, self.medium(), "--set", path)[1])

    def test_epoch_fits_the_tpm(self):
        config, top = EMULATED + "CONFIG_OTA_FLOOR_TPM_NV=y\n", sign_ota.floor_max()
        for epoch, code in ((top, 0), (top + 1, 1)):
            with self.subTest(epoch=epoch):
                self.assertEqual(self.run_tool(config, self.medium(), "--epoch", str(epoch))[0], code)

    def test_older_set_does_not_stay(self):
        medium = self.medium()
        self.assertEqual(self.run_tool(EMULATED, medium)[0], 0)
        self.assertEqual(self.run_tool(RELEASE, medium)[0], 0)
        self.without_set(medium)

    def test_no_room_leaves_none(self):
        medium = self.medium(kib=400, **{"SH.ELF": b"s" * 200_000})
        code, text = self.run_tool(EMULATED, medium)
        self.assertEqual((code, "does not fit" in text), (1, True), text)
        self.without_set(medium)

    def test_slot_a_holds_the_kernel(self):
        code, text = self.run_tool(EMULATED, medium := self.medium(**{"KERN_A.BIN": b"older"}))
        self.assertEqual((code, "slot A holds another kernel" in text), (1, True), text)
        self.without_set(medium)

    def test_recovery_medium_drops_the_set(self):
        medium = self.medium()
        self.assertEqual(self.run_tool(EMULATED, medium)[0], 0)
        r = subprocess.run([sys.executable, ROOT / "tools/sign/recovery_slot.py", "--kconfig", self.work / "config", "--kernel", self.work / "kernel",
                            "--medium", medium, "--pub", self.work / "pub", "--request", self.work / "out", "--starts"],
                           capture_output=True, text=True, check=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.without_set(medium, recovery_slot.STARTS_R)

    def test_set_goes_on_before_the_disk(self):
        recipe = (ROOT / "mk/kernel.mk").read_text().split("\nbuild-configured:\n")[1].split("\n\n")[0]
        steps = [recipe.index(f"--no-print-directory {goal}") for goal in ("efi-slot-a", "tpm-approval", "recovery-slot", "system-set", "efi-disk", "system-disk")]
        self.assertEqual(steps, sorted(steps))
        self.assertIn("$(call QEMU_CONFIG,BOOT_SLOTS)),$(MAKE) --no-print-directory system-set,:)", recipe)


if __name__ == "__main__":
    unittest.main()
