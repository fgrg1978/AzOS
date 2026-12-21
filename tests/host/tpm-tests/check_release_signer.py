#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Check a release producer against the records consumed by the swtpm host tests.

Run with an optional path to the producer's tools/sign directory.
"""
import argparse
import contextlib
import hashlib
import io
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SUITE = Path(__file__).resolve().parent
TOOLS = SUITE.parents[2] / "tools"
IMAGE = bytes([0xA1]) * 32
PCR = 8
SCALAR = int.from_bytes(hashlib.sha256(b"AzOS release policy interoperability fixture").digest(), "big")


def stamp_kernel(path, machine, address):
    data = vector(va=address)
    struct.pack_into("<H", data, 18, machine)
    path.write_bytes(data)
    image_id_cli(path, "--embed")


class ReleaseSigner(unittest.TestCase):
    def setUp(self):
        with (SUITE / "fixtures/release-policy.txt").open() as fixture:
            self.samples = {label: bytes.fromhex(value) for label, value in map(str.split, fixture)}
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.config = self.directory / "board.config"
        self.output = self.directory / "release.tpl"

    def configure(self, rollback):
        self.config.write_text("CONFIG_KEYSTORE_TPM_NV_AUTHORIZE=y\nCONFIG_TPM_PCR_BASE=8\n"
                               "CONFIG_OTA_FLOOR_BOOTMETA=y\n"
                               f"CONFIG_KEYSTORE_TPM_POLICY_KEY=\"{self.samples['public'].hex()}\"\n"
                               + ("CONFIG_KEYSTORE_TPM_NV_ROLLBACK=y\n" if rollback else ""))

    def cli(self, *args):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            with patch.object(tp, "load_scalar", return_value=SCALAR):
                try:
                    return tp.main(["--kconfig", str(self.config), *args])
                except SystemExit as error:
                    if isinstance(error.code, str):
                        return 1
                    return error.code or 0

    def sign(self, epoch):
        self.output.unlink(missing_ok=True)
        return self.cli("--image-id", IMAGE.hex(), "--key", "fixture", "--epoch", epoch, "-o", str(self.output))

    def test_elf_approval_follows_the_kernel_measurement(self):
        self.configure(False)
        kernel = self.directory / "kernel.elf"
        for machine in (243, 183, 62):
            with self.subTest(machine=machine):
                stamp_kernel(kernel, machine, 0x80000000)
                self.assertEqual(self.cli("--elf", str(kernel), "--key", "fixture", "--epoch", "none",
                                          "-o", str(self.output)), 0)
                self.assertEqual(self.cli("--check", str(self.output), "--image-id", GOLDEN), 0)
                stamp_kernel(kernel, machine, 0x84000000)
                self.assertEqual(self.cli("--check", str(self.output), "--elf", str(kernel)), 0)
                changed = bytearray(kernel.read_bytes())
                changed[0x100] ^= 1
                kernel.write_bytes(changed)
                self.assertEqual(self.cli("--check", str(self.output), "--elf", str(kernel)), 1)
                kernel.write_bytes(b"truncated ELF")
                self.output.unlink()
                self.assertNotEqual(self.cli("--elf", str(kernel), "--key", "fixture", "--epoch", "none",
                                             "-o", str(self.output)), 0)
                self.assertFalse(self.output.exists())

    def test_signed_records(self):
        self.assertTrue(tp.public_xy(SCALAR) == self.samples["public"], "fixture signer changed")
        for label in ("none", "0", "5", "6", "64"):
            with self.subTest(epoch=label):
                self.configure(label != "none")
                self.assertEqual(self.sign(label), 0)
                self.assertEqual(self.output.read_bytes(), self.samples[label])
                self.assertEqual(self.cli("--check", str(self.output), "--image-id", IMAGE.hex()), 0)
                self.assertEqual(self.cli("--check", str(self.output), "--image-id", bytes(32).hex()), 1)
                data = bytearray(self.samples[label])
                data[-1] ^= 1
                self.output.write_bytes(data)
                self.assertEqual(self.cli("--check", str(self.output)), 1)

    def test_epoch_limits(self):
        self.configure(True)
        self.assertEqual(tp.FLOOR_MAX, 64)
        for label in ("65", "0x41", "0xfffffffe", "none"):
            with self.subTest(epoch=label):
                self.assertEqual(self.sign(label), 2)
                self.assertFalse(self.output.exists())
        self.configure(False)
        self.assertEqual(self.sign("0"), 2)
        for epoch in (65, 0xFFFF_FFFE):
            with self.assertRaises(ValueError):
                tp.make(SCALAR, PCR, IMAGE, epoch)
            invalid = self.signed_past_floor(epoch)
            with self.assertRaises(ValueError):
                tp.check(invalid, self.samples["public"], PCR)
            self.output.write_bytes(invalid)
            self.assertEqual(self.cli("--check", str(self.output)), 1)

    def signed_past_floor(self, epoch):
        # A valid signature distinguishes rejecting the epoch from rejecting a damaged record.
        name = tp.key_name(self.samples["public"])
        approved = tp.policy_or(tp.approved_branches(tp.stage(PCR, IMAGE), epoch, name))
        signature = tp.sign(SCALAR, tp.approval_hash(approved))
        return struct.pack("<4sHHI32s64s", b"TPOL", 1, 0, epoch, IMAGE, signature)

    def test_bundle_requires_the_same_epoch(self):
        self.configure(True)
        payload = self.directory / "payload"
        payload.write_bytes(b"fixture")
        bundle = self.directory / "set.azu"
        outer = sign_ota.sigalg.Signer(bytes(32))
        for epoch, record, expected in [(5, self.samples["5"], 0), (4, self.samples["5"], 1),
                                        (6, self.samples["5"], 1), (5, None, 1),
                                        (0xFFFF_FFFE, self.signed_past_floor(0xFFFF_FFFE), 1)]:
            with self.subTest(epoch=epoch, expected=expected):
                bundle.unlink(missing_ok=True)
                args = [str(bundle), "--kconfig", str(self.config), "--fw-version", "1", "--epoch", str(epoch)]
                for part in ("--kernel", "--caps", "--caps-sig", "--sched", "--config"):
                    args.extend([part, str(payload)])
                if record is not None:
                    self.output.write_bytes(record)
                    args.extend(["--approval", str(self.output)])
                with patch.object(sign_ota, "load_key", return_value=outer), \
                     contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(sign_ota.bundle_main(args), expected)
                if expected:
                    self.assertFalse(bundle.exists())
                else:
                    entry = struct.pack("<B3xI12s", 6, len(record), b"KERN.TPL") + hashlib.sha256(record).digest()
                    self.assertIn(entry, bundle.read_bytes())
                    self.assertTrue(bundle.read_bytes().endswith(record))


def canaries():
    original_names = tp.floor_names
    records = "test_signed_records"
    mutations = [
        (tp, "floor_operand", lambda epoch: bytes(8), records),
        (tp, "stage_value", lambda image: hashlib.sha256(bytes(32) + hashlib.sha256(image).digest()).digest(), records),
        (tp, "floor_names", lambda key, written: original_names(key, False), records),
        (tp, "POLICY_REF", b"another policy", records),
        (tp, "floor_bits", lambda epoch: 1 << (epoch % 64), records),
        (tp, "ROOT_COMMANDS", tp.ROOT_COMMANDS[::-1], records),
        (tp, "epoch_refusal", lambda epoch: None, "test_epoch_limits"),
        (tp.image_id_mod, "measure", lambda elf: (0, hashlib.sha256(elf).digest()),
         "test_elf_approval_follows_the_kernel_measurement"),
    ]
    for module, attr, replacement, case in mutations:
        with patch.object(module, attr, replacement):
            result = unittest.TestResult()
            ReleaseSigner(case).run(result)
        if result.errors or not result.failures:
            raise RuntimeError(f"{attr}: expected an assertion failure in {case}")
        print(f"{attr} -> {case}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sign_dir", nargs="?", type=Path, default=TOOLS / "sign")
    parser.add_argument("--canary", action="store_true")
    args = parser.parse_args()
    if not (args.sign_dir / "tpm_policy.py").is_file():
        parser.error("supply the tools/sign directory of the TPM release producer")
    sys.path.insert(0, str(TOOLS / "lib"))
    import azos_tools  # registers the checkout's shared tools
    sys.path.insert(0, str(args.sign_dir.resolve()))
    import sign_ota
    import tpm_policy as tp
    from test_image_id import GOLDEN, cli as image_id_cli, vector

    result = unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(ReleaseSigner))
    if not result.wasSuccessful():
        sys.exit(1)
    if args.canary:
        canaries()
