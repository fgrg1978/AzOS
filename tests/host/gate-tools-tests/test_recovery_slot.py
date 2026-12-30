#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The recovery slot an image that enforces signatures gets (tools/sign/recovery_slot.py), and the image targets that ask for
it. Nothing is built: the volumes are small FAT images and the targets are read from make's plan.
Run: python3 tests/host/gate-tools-tests/test_recovery_slot.py"""

import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools/sign"))
import keyset_record as ks  # noqa: E402
import recovery_slot  # noqa: E402
import sigalg  # noqa: E402

ENFORCED = "CONFIG_SECURE_BOOT_ENFORCED=y\nCONFIG_BOOT_SLOTS=y\n"
EMULATED = ENFORCED + "CONFIG_BUILD_TYPE_DEV=y\nCONFIG_BOARD_QEMU=y\n"
RELEASE = ENFORCED + "CONFIG_BUILD_TYPE_RELEASE=y\nCONFIG_BOARD_QEMU=y\n"
ROTATES = "CONFIG_KEY_ROTATION=y\nCONFIG_KEY_SET_MAX=3\n"
KERNEL = b"this build's kernel" * 200
RECOVERY = b"a kernel kept for recovery" * 200
STOP = "update keys could not be retired on this machine"


class Case(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.key, self.other = sigalg.Signer(b"\x11" * 32), sigalg.Signer(b"\x22" * 32)
        (self.work / "pub").write_bytes(self.key.public)
        (self.work / "kernel").write_bytes(KERNEL)
        self.recovery = self.work / "recovery"
        self.recovery.write_bytes(RECOVERY)


class Slot(Case):
    def volume(self, kib=512):
        path = self.work / "volume.img"
        path.write_bytes(bytes(kib * 1024))
        subprocess.run(["mkfs.fat", str(path)], check=True, capture_output=True)
        return path

    def slot(self, medium):
        def one(name):
            if medium.is_dir():
                return (medium / name).read_bytes() if (medium / name).exists() else None
            r = subprocess.run(["mcopy", "-i", medium, f"::{name}", "-"], capture_output=True, check=False)
            return r.stdout if r.returncode == 0 else None
        return tuple(map(one, recovery_slot.SLOT))

    def run_tool(self, config, medium, *more):
        (self.work / "config").write_text(config)
        r = subprocess.run([sys.executable, ROOT / "tools/sign/recovery_slot.py", "--kconfig", self.work / "config", "--kernel",
                            self.work / "kernel", "--medium", medium, "--pub", self.work / "pub", "--request",
                            self.work / "out/to-sign", *more], capture_output=True, text=True, check=False)
        return r.returncode, r.stdout + r.stderr

    def signed(self, signer=None, kind="recovery", image=RECOVERY):
        Path(f"{self.recovery}.sig").write_bytes(sigalg.rsig(signer or self.key, image, 7, kind))
        return "--recovery", self.recovery

    def test_an_emulated_image_is_signed_by_the_test_key(self):
        medium = self.volume()
        code, text = self.run_tool(EMULATED, medium)
        self.assertEqual(code, 0, text)
        self.assertIn("signed with the TEST key: a development image", text)
        image, sig = self.slot(medium)
        self.assertEqual(image, KERNEL)
        recovery_slot.check((ROOT / "tools/keys/test_pub.bin").read_bytes(), image, sig)

    def test_an_image_without_a_signature_stops(self):
        for config in (RELEASE, ENFORCED + "CONFIG_BUILD_TYPE_DEV=y\nCONFIG_BOARD_GENERIC=y\n"):
            with self.subTest(config=config):
                medium = self.volume()
                code, text = self.run_tool(config, medium)
                self.assertEqual(code, 1, text)
                self.assertIn(STOP, text)
                self.assertIn(f"RECOVERY_KERNEL={self.work / 'out/to-sign'}", text)
                self.assertEqual(self.slot(medium), (None, None))
                self.assertEqual((self.work / "out/to-sign").read_bytes(), KERNEL)

    def test_a_signed_recovery_goes_on_each_medium(self):
        folder = self.work / "card"
        folder.mkdir()
        for medium in (self.volume(), folder):
            with self.subTest(medium=medium.name):
                code, text = self.run_tool(RELEASE, medium, *self.signed())
                self.assertEqual(code, 0, text)
                self.assertEqual(self.slot(medium), (RECOVERY, Path(f"{self.recovery}.sig").read_bytes()))

    def test_a_signature_the_device_refuses_stops(self):
        medium = self.volume()
        for sign, why in ((dict(signer=self.other), "another key"), (dict(kind="kernel"), "ordinary kernel"),
                          (dict(kind="module"), "another image"), (dict(image=KERNEL), "another image")):
            with self.subTest(why=why, sign=sign):
                code, text = self.run_tool(RELEASE, medium, *self.signed(**sign))
                self.assertEqual(code, 1, text)
                self.assertIn(why, text)
                self.assertIn(STOP, text)
                self.assertEqual(self.slot(medium), (None, None))
        self.signed()
        for sig in (b"", b"RSIG", Path(f"{self.recovery}.sig").read_bytes() + b"x"):
            Path(f"{self.recovery}.sig").write_bytes(sig)
            self.assertIn("not one of", self.run_tool(RELEASE, medium, "--recovery", self.recovery)[1])

    def test_an_empty_update_key_checks_nothing(self):
        for pub in (bytes(32), b""):
            with self.subTest(pub=pub):
                (self.work / "pub").write_bytes(pub)
                code, text = self.run_tool(RELEASE, self.volume(), *self.signed())
                self.assertEqual((code, "is not a key" in text), (1, True), text)

    def test_the_slot_of_an_earlier_build_does_not_stay(self):
        medium = self.volume()
        self.assertEqual(self.run_tool(EMULATED, medium)[0], 0)
        self.assertEqual(self.run_tool(RELEASE, medium)[0], 1)
        self.assertEqual(self.slot(medium), (None, None))

    def test_a_volume_with_no_room_stops(self):
        medium = self.volume(kib=64)
        (self.work / "kernel").write_bytes(b"k" * 100_000)
        code, text = self.run_tool(EMULATED, medium)
        self.assertEqual((code, "KERN_R.BIN (100000 bytes) does not fit" in text), (1, True), text)
        self.assertEqual(self.slot(medium), (None, None))

    def files(self, medium):
        return {p.name for p in medium.iterdir()}

    def used_medium(self):
        """A volume that already started: a system in A, half an update in B, its records."""
        medium = self.work / "medium"
        medium.mkdir()
        for name in (*recovery_slot.OTHER_SLOTS, *recovery_slot.RECORDS, "CONFIG.INI"):
            (medium / name).write_bytes(b"active_slot=a")
        return medium

    def test_a_medium_starts_recovery_alone(self):
        self.starts_alone(KERNEL, EMULATED)

    def test_signed_medium_starts_alone(self):
        """The same with a key of its own: a mutant's copy of the tree holds no private key."""
        self.starts_alone(RECOVERY, RELEASE, *self.signed(), "--kernel", self.recovery)

    def starts_alone(self, kernel, config, *more):
        medium = self.used_medium()
        code, text = self.run_tool(config, medium, "--starts", *more)
        self.assertEqual(code, 0, text)
        self.assertEqual(self.files(medium), {"KERN_R.BIN", "KERN_R.SIG", "BOOTMETA", "CONFIG.INI"})
        record = (medium / "BOOTMETA").read_text().splitlines()
        self.assertLessEqual({"factory=1", "active_slot=r", "last_good=r"}, set(record))
        self.assertEqual((medium / "KERN_R.BIN").read_bytes(), kernel)

    def test_a_medium_of_another_kernel_stops(self):
        medium = self.used_medium()
        code, text = self.run_tool(RELEASE, medium, "--starts", *self.signed())
        self.assertEqual((code, "carries another kernel" in text), (1, True), text)
        self.assertEqual(self.slot(medium), (None, None))
        code, text = self.run_tool(RELEASE, medium, "--starts", *self.signed(), "--kernel", self.recovery)
        self.assertEqual(code, 0, text)

    def records(self, *changes, update=None, module=ks.NO_KEY):
        """A chain of (operation, epoch, operand), and what the tool is told of it."""
        root = sigalg.Signer(b"\x52" * 32)
        (self.work / "root").write_bytes(root.public)
        prev, chain = ks.genesis(sigalg.info()[0], update or self.key.public, module, root.public), []
        for seq, (op, epoch, operand) in enumerate(changes, 1):
            chain.append(ks.record(root, seq, op, epoch, operand, prev))
            prev = hashlib.sha256(chain[-1]).digest()
        (self.work / "records").write_bytes(b"".join(chain))
        return chain

    def make_medium(self, config, signer=None):
        """A medium of the kernel that `signer` signed, None for the TEST key, with the records of `records`."""
        medium = self.work / "stick"
        medium.mkdir(exist_ok=True)
        signed = (*self.signed(signer), "--kernel", self.recovery) if signer else ()
        code, text = self.run_tool(config, medium, "--starts", "--records", self.work / "records", "--root", self.work / "root", *signed)
        return medium, code, text

    def test_medium_gets_key_records(self):
        new, last = sigalg.Signer(b"\x33" * 32), sigalg.Signer(b"\x44" * 32)
        module = (ROOT / "tools/keys/test_module_pub.bin").read_bytes()
        mine = sigalg.key_id(1, self.key.public)
        for changes, embeds, signers, retired in (
                ([("add", 0, new.public)], ks.NO_KEY, (self.key, new), (last,)),
                ([("add", 0, new.public), ("revoke", 0, mine)], ks.NO_KEY, (new,), (self.key,)),
                ([("add", 1, new.public), ("raise", 1, b"")], ks.NO_KEY, (new,), (self.key,)),
                ([("rotate", 1, new.public), ("rotate", 2, last.public)], module, (last,), (self.key, new))):
            with self.subTest(changes=[c[0] for c in changes]):
                chain = b"".join(self.records(*changes, module=embeds))
                for signer in signers:
                    medium, code, text = self.make_medium(RELEASE + ROTATES, signer)
                    self.assertEqual((code, f"{len(chain)} bytes of key records" in text), (0, True), text)
                    self.assertEqual([(medium / f"KEYSET.{m}").read_bytes() for m in "AB"], [chain, chain])
                for signer in retired:
                    _, code, text = self.make_medium(RELEASE + ROTATES, signer)
                    self.assertEqual((code, "another key signed it" in text), (1, True), text)

    def test_bad_key_records_stop(self):
        new, last = sigalg.Signer(b"\x33" * 32), sigalg.Signer(b"\x44" * 32)
        mine = sigalg.key_id(1, self.key.public)

        def told(why, config=RELEASE + ROTATES):
            medium, code, text = self.make_medium(config, self.key)
            self.assertEqual((code, why in text), (1, True), text)
            self.assertEqual(self.slot(medium), (None, None))

        first, second = self.records(("add", 0, new.public), ("add", 0, last.public))
        told("follows no key records", RELEASE)
        for chain, why in ((b"", "0 bytes"), (first + second[:-1], "record 2 is cut"), (second, "record 1 does not follow"),
                           (first + first, "record 2 does not follow"), (first[:-1] + bytes([first[-1] ^ 1]), "not signed by the root"),
                           (first * 25, "a machine keeps")):
            with self.subTest(why=why):
                (self.work / "records").write_bytes(chain)
                told(why)
        for changes in ([("rotate", 0, new.public)], [("add", 0, self.key.public)], [("revoke", 0, mine)], [("raise", 1, b"")],
                        [("revoke", 0, sigalg.key_id(1, new.public))],
                        [("add", 0, sigalg.Signer(bytes([n]) * 32).public) for n in (0x61, 0x62, 0x63)]):
            with self.subTest(changes=[c[0] for c in changes]):
                self.records(*changes)
                told(f"key record {len(changes)} is one the device refuses")
        self.records(("add", 0, new.public), module=b"\x07" * 32)
        told("does not follow the keys of this build")
        test_key = (ROOT / "tools/keys/test_pub.bin").read_bytes()
        self.records(("rotate", 1, new.public), update=test_key)
        self.assertIn("retired the TEST key", self.make_medium(EMULATED + ROTATES)[2])

    def test_medium_without_records_says_so(self):
        for config, said in ((EMULATED + ROTATES, True), (EMULATED, False)):
            with self.subTest(config=config):
                code, text = self.run_tool(config, self.volume(), "--starts")
                self.assertEqual((code, "has no key records" in text), (0, said), text)

    def test_a_medium_needs_the_recovery_role(self):
        for config in ("CONFIG_BOOT_SLOTS=y\n", "CONFIG_SECURE_BOOT_ENFORCED=y\n"):
            with self.subTest(config=config):
                code, text = self.run_tool(config, self.volume(), "--starts")
                self.assertEqual((code, "no recovery medium" in text), (1, True), text)

    def test_a_build_that_enforces_nothing_is_left_alone(self):
        medium = self.volume()
        for config in (EMULATED.replace("CONFIG_SECURE_BOOT_ENFORCED=y\n", ""), EMULATED.replace("CONFIG_BOOT_SLOTS=y\n", "")):
            with self.subTest(config=config):
                self.assertEqual(self.run_tool(config, medium), (0, ""))
                self.assertEqual(self.slot(medium), (None, None))


class Targets(Case):
    """Which image targets ask for the slot, with what kernel and on what medium."""

    def make(self, config, *args):
        (self.work / "config").write_text(config)
        env = {k: v for k, v in os.environ.items() if k not in ("MAKEFLAGS", "MAKELEVEL")}
        env.update(AZOS_OUT=str(self.work / "out"), CARGO_NET_OFFLINE="true")
        r = subprocess.run(["make", *args, f"KCONFIG_CONFIG={self.work / 'config'}", f"SYSTEM_KCONFIG={self.work / 'config'}",
                            f"PROD_PUBKEY_PATH={self.work / 'pub'}"], cwd=ROOT, env=env, capture_output=True, text=True, check=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.replace("\\\n", " ").replace(str(self.work / "out/build") + "/", "")

    def test_a_configured_build_fills_the_slot_on_each_isa(self):
        call = re.compile(r"recovery_slot\.py --kconfig \S+ --kernel (\S+) --medium (\S+)\s+--pub \"(\S+)\" --request \S+ --recovery '(\S*)'")
        efi = "CONFIG_X86_BOOT_EFI=y\n"
        for isa, more, emulated, release, volume in (
                ("riscv64", "", "KERN_R.BIN", "kernel-riscv64.bin", "disk-system"),
                ("aarch64", "", "KERN_R.BIN", "kernel-aarch64.img", "disk-aarch64-system"),
                ("x86_64", "", "KERN_R.BIN", "kernel-x86_64.elf", "disk-x86_64-system"),
                ("x86_64", efi, "kernel-x86_64-efi.payload", "kernel-x86_64-efi.payload", "disk-x86_64-system")):
            for config, kernel, medium in ((EMULATED, emulated, f"{volume}-signed.img"), (RELEASE, release, f"{volume}.img")):
                with self.subTest(isa=isa, more=more, config=config):
                    plan = self.make(f"CONFIG_ARCH_{isa.upper()}=y\n{more}{config}", "-n", "recovery-slot", "RECOVERY_KERNEL=/signed/kernel")
                    self.assertEqual(call.findall(plan), [(kernel, medium, str(self.work / "pub"), "/signed/kernel")], plan)
                    self.assertEqual("objcopy -O binary" in plan, kernel == "kernel-riscv64.bin")

    def test_the_slot_is_there_before_the_disk_is_made(self):
        recipe = (ROOT / "mk/kernel.mk").read_text().split("\nbuild-configured:\n")[1].split("\n\n")[0]
        steps = [recipe.index(f"--no-print-directory {goal}") for goal in ("efi-slot-a", "recovery-slot", "efi-disk", "system-disk")]
        self.assertEqual(steps, sorted(steps))
        self.assertIn("$(call QEMU_CONFIG,SECURE_BOOT_ENFORCED)),$(MAKE) --no-print-directory recovery-slot,:)", recipe)

    def test_a_medium_is_named_by_content(self):
        recipe = (ROOT / "mk/kernel.mk").read_text().split("\nrecovery-medium:\n")[1].split("\n\n")[0]
        self.assertIn("make_parted_disk.py --gpt --esp $(RECOVERY_MEDIUM).vol $(RECOVERY_MEDIUM)", recipe)
        steps = [recipe.index(step) for step in ("--starts", "::EFI/BOOT/BOOTX64.EFI", "repair_set.py", "make_parted_disk.py")]
        self.assertEqual(steps, sorted(steps))

    def test_recipe_passes_key_records(self):
        recipe = (ROOT / "mk/kernel.mk").read_text().split("\nrecovery-medium:\n")[1].split("\n\n")[0]
        self.assertIn("--starts \\\n\t    --records '$(KEY_RECORDS)' --root \"$(or $(ROOT_PUBKEY_PATH),tools/keys/root_pub.bin)\" "
                      "--module '$(MODULE_PUBKEY_PATH)'\n", recipe)

    def test_a_volume_that_holds_three_kernels_is_larger(self):
        base = "CONFIG_ARCH_X86_64=y\nCONFIG_X86_BOOT_EFI=y\n"
        self.assertEqual([self.make(base + more, "-s", "print-X86_SYS_KIB").strip() for more in ("", ENFORCED)], ["65536", "196608"])

    def test_each_board_image_asks_for_its_slot(self):
        text = (ROOT / "mk/kernel.mk").read_text()
        for goal, call in (("vf2", "$(VF2_KCONFIG),$(VF2_BIN),$(VF2_DISK)"),
                           ("k1", "$(K1_KCONFIG),$(K1_BIN),$(OUT_BUILD)/disk-board-k1.img"),
                           ("build-fleet", "$(OUT_BUILD)/fleet.config,$(OUT_BUILD)/kernel-fleet.bin,$(OUT_BUILD)/disk-board-fleet.img"),
                           ("rpi5-image", "$(KCONFIG_CONFIG),$(RPI5_IMG),$(patsubst %/,%,$(dir $(RPI5_IMG)))")):
            with self.subTest(goal=goal):
                recipe = re.search(rf"^{goal}:.*\n((?:\t.*\n)+)", text, re.M)[1]
                asked = recipe.find(f"\t@$(call recovery_slot,{call})\n")
                self.assertGreater(asked, recipe.rindex("-O binary"))
        for board, volume in (("vf2", "$(VF2_DISK)"), ("k1", "$(OUT_BUILD)/disk-board-k1.img")):
            self.assertIn(f"$(call card_recovery,{volume},/mnt/{board}boot) && \\\n", text)


if __name__ == "__main__":
    unittest.main()
