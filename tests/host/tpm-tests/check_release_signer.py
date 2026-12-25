#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The release signer (tools/sign/tpm_approval.py) against `fixtures/release-policy.txt`, which the Rust tests
parse and verify with the driver, and against the files a build leaves.

The fixture's `none` and `two` are the signer's own bytes. The lines named by an epoch are records of the same key with a
floor condition, which the driver parses and neither the kernel nor the signer takes. `v1` is a record of the format before.
"""
import contextlib
import hashlib
import io
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SUITE = Path(__file__).resolve().parent
TOOLS = SUITE.parents[2] / "tools"
sys.path.insert(0, str(TOOLS / "lib"))
import azos_tools  # noqa: E402, F401  registers the checkout's shared tools
import tpm_approval as ta  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from test_image_id import GOLDEN, cli as image_id_cli, vector  # noqa: E402

IMAGE, LOADER, OTHER = bytes([0xA1]) * 32, bytes([0x4C]) * 32, bytes([0x66]) * 32
PCR = 8
KEY = ec.derive_private_key(
    int.from_bytes(hashlib.sha256(b"AzOS release policy interoperability fixture").digest(), "big"), ec.SECP256R1())
STRANGER = ec.derive_private_key(7, ec.SECP256R1())


def fixture():
    with (SUITE / "fixtures/release-policy.txt").open() as lines:
        return {label: bytes.fromhex(value) for label, value in map(str.split, lines)}


def efi(code=b"loader", certificate=b"", checksum=0, tail=b""):
    """A PE32+ image of two sections, the second first in the file, and the digest a firmware takes of it."""
    b = bytearray(0x200)
    b[:2] = b"MZ"
    struct.pack_into("<I", b, 0x3C, 0x40)
    struct.pack_into("<4sHH12xHH", b, 0x40, b"PE\0\0", 0x8664, 2, 240, 0x22)
    opt = 0x58
    struct.pack_into("<H", b, opt, 0x20B)
    struct.pack_into("<II", b, opt + 60, 0x200, checksum)
    struct.pack_into("<I", b, opt + 108, 16)
    first, second = b"\x11" * 0x40, code.ljust(0x40, b"\0")
    struct.pack_into("<II", b, opt + 240 + 16, 0x40, 0x240)
    struct.pack_into("<II", b, opt + 280 + 16, 0x40, 0x200)
    cert_entry = opt + 112 + 32
    if certificate:
        struct.pack_into("<II", b, cert_entry, 0x280 + len(tail), len(certificate))
    hashed = b[:opt + 64] + b[opt + 68:cert_entry] + b[cert_entry + 8:] + second + first + tail
    return bytes(b) + second + first + tail + certificate, hashlib.sha256(hashed).digest()


class ReleaseSigner(unittest.TestCase):
    def setUp(self):
        self.samples = fixture()
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name)
        self.config, self.tpl, self.request = self.dir / "config", self.dir / "KERN_A.TPL", self.dir / "request"
        self.kernel, self.loader, self.shim = self.dir / "kernel.elf", self.dir / "BOOTX64.EFI", self.dir / "SHIM.EFI"
        self.stamp(62)
        self.loader.write_bytes(efi()[0])
        self.shim.write_bytes(efi(b"shim")[0])
        (self.dir / "test_priv.bin").write_bytes(bytes(range(32)))
        environment = patch.dict(os.environ, AZOS_TEST_KEYS_DIR=str(self.dir))
        environment.start()
        self.addCleanup(environment.stop)
        self.configure()

    def stamp(self, machine, address=0x80000000):
        data = vector(va=address)
        struct.pack_into("<H", data, 18, machine)
        self.kernel.write_bytes(data)
        image_id_cli(self.kernel, "--embed")

    def configure(self, key=KEY, dev=False, strict=True):
        text = "" if key is None else ta.key_xy(key.public_key()).hex()
        self.config.write_text(f"CONFIG_BUILD_TYPE_{'DEV' if dev else 'RELEASE'}=y\nCONFIG_KEYSTORE_TPM_NV_AUTHORIZE=y\n"
                               f"CONFIG_TPM_PCR_BASE={PCR}\nCONFIG_KEYSTORE_TPM_POLICY_KEY=\"{text}\"\n"
                               + ("CONFIG_KEYSTORE_TPM_BOOT_CODE=y\n" if strict else ""))

    def cli(self, command, *args):
        """(exit status, everything printed)."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            try:
                status = ta.main([command, "--kconfig", str(self.config), *map(str, args)])
            except SystemExit as error:
                status = error.code
        return status, out.getvalue()

    def refuses(self, why, command, *args):
        status, said = self.cli(command, *args)
        self.assertEqual(status, 1, said)
        self.assertIn(why, said)

    def files(self, *loaders):
        return ["--elf", self.kernel, *(x for path in loaders or [self.loader] for x in ("--loader", path))]

    def pem(self, key):
        path = self.dir / "release.pub"
        path.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                       serialization.PublicFormat.SubjectPublicKeyInfo))
        return path

    def signatures(self, key):
        """What the owner of `key` brings back for the request."""
        args = []
        for name in ("policy", "loaders"):
            path = self.dir / f"{name}.sig"
            path.write_bytes(key.sign((self.request / f"{name}.msg").read_bytes(), ec.ECDSA(hashes.SHA256())))
            args += [f"--{name}-sig", path]
        return args

    def approve(self, *loaders, key=KEY):
        self.assertEqual(self.cli("request", *self.files(*loaders), "-o", self.request)[0], 0)
        status, said = self.cli("assemble", self.request, *self.signatures(key), "-o", self.tpl)
        self.assertEqual(status, 0, said)

    def test_fixture_is_the_signers(self):
        self.assertEqual(ta.key_xy(KEY.public_key()), self.samples["public"])
        for label, loaders in (("none", [LOADER]), ("two", [LOADER, OTHER])):
            self.assertEqual(ta.sign(KEY, PCR, IMAGE, loaders), self.samples[label])
            ta.check(self.samples[label], self.samples["public"], PCR, IMAGE, loaders)

    def test_other_versions_and_epochs_are_refused(self):
        self.tpl.write_bytes(self.samples["v1"])
        self.refuses("version 1, this kernel takes 2", "check", self.tpl, *self.files())
        for label in ("0", "5", "6", "64"):
            with self.assertRaisesRegex(ta.Refused, f"names epoch {label}:"):
                ta.parse(self.samples[label])
        good = self.samples["none"]
        for bad in (b"", good[:-1], good + b"\0", b"X" + good[1:], good[:6] + b"\2\0" + good[8:], good[:6] + b"\0\0" + good[8:172]):
            with self.assertRaises(ta.Refused):
                ta.parse(bad)

    def test_every_signed_byte_counts(self):
        good = self.samples["two"]
        for at in range(12, len(good)):
            bad = bytearray(good)
            bad[at] ^= 1
            with self.assertRaises(ta.Refused, msg=f"offset {at}"):
                ta.check_signatures(bytes(bad), self.samples["public"], PCR)
        with self.assertRaises(ta.Refused):
            ta.check_signatures(good, self.samples["public"], PCR + 1)

    def test_loader_digest_is_the_firmwares(self):
        plain, digest = efi()
        self.assertEqual(ta.authenticode(plain), digest)
        for same in (efi(checksum=0x1234), efi(certificate=b"certificate table")):
            self.assertNotEqual(same[0], plain)
            self.assertEqual(ta.authenticode(same[0]), digest)
        self.assertEqual(ta.authenticode(efi(tail=b"after the sections", certificate=b"cert")[0]), efi(tail=b"after the sections")[1])
        unhashed = {*range(0x58 + 64, 0x58 + 68), *range(0x58 + 144, 0x58 + 152)}
        for at in {0x80, *range(0x1F0, len(plain))} - unhashed:
            changed = bytearray(plain)
            changed[at] ^= 1
            self.assertNotEqual(ta.authenticode(bytes(changed)), digest, f"offset {at:#x}")
        for bad in (b"", b"MZ", plain[:0x240], b"ELF" + plain[3:], plain[:0x40] + b"XX" + plain[0x42:]):
            with self.assertRaises(ta.Refused):
                ta.authenticode(bad)

    def test_approval_of_the_built_files(self):
        for machine in (243, 183, 62):
            with self.subTest(machine=machine):
                self.stamp(machine)
                self.approve(self.loader, self.shim)
                self.assertEqual(ta.parse(self.tpl.read_bytes())[:2],
                                 (bytes.fromhex(GOLDEN), [efi()[1], efi(b"shim")[1]]))
                self.stamp(machine, 0x84000000)
                self.assertEqual(self.cli("check", self.tpl, *self.files(self.shim, self.loader))[0], 0)
        changed = bytearray(self.kernel.read_bytes())
        changed[0x100] ^= 1
        self.kernel.write_bytes(changed)
        self.refuses("not its own", "check", self.tpl, *self.files(self.loader, self.shim))
        image_id_cli(self.kernel, "--embed")
        self.refuses("approves image", "check", self.tpl, *self.files(self.loader, self.shim))

    def test_missing_and_extra_loaders_are_refused(self):
        self.approve(self.loader)
        self.refuses("is not in the signed list", "check", self.tpl, *self.files(self.loader, self.shim))
        self.approve(self.loader, self.shim)
        self.refuses("none of the files given", "check", self.tpl, *self.files(self.loader))
        self.refuses("the same loader", "request", *self.files(self.loader, self.loader), "-o", self.request)
        many = [self.dir / f"{i}.efi" for i in range(ta.LOADERS_MAX + 1)]
        for i, path in enumerate(many):
            path.write_bytes(efi(b"%d" % i)[0])
        self.refuses("signs 1 to 8", "request", *self.files(*many), "-o", self.request)
        self.refuses("not an EFI application", "request", *self.files(self.kernel), "-o", self.request)

    def test_a_board_without_loaders(self):
        none = ["--elf", self.kernel, "--no-loader"]
        self.refuses("must name the loaders", "request", *none, "-o", self.request)
        self.configure(strict=False)
        self.assertEqual(self.cli("request", *none, "-o", self.request)[0], 0)
        self.assertEqual(ta.parse((self.request / "unsigned.tpl").read_bytes())[1], [ta.NO_LOADER])
        self.assertEqual(self.cli("request", "--elf", self.kernel, "-o", self.request)[0], 2, "neither answer given")

    def test_wrong_key_is_refused(self):
        self.approve()
        self.refuses("is not", "check", self.tpl, *self.files(), "--pub", self.pem(STRANGER))
        self.assertEqual(self.cli("check", self.tpl, *self.files(), "--pub", self.pem(KEY))[0], 0)
        self.tpl.unlink()
        self.refuses("not by this key", "assemble", self.request, *self.signatures(STRANGER), "-o", self.tpl)
        policy, loaders = self.signatures(KEY)[1::2]
        self.refuses("not by this key", "assemble", self.request, "--policy-sig", loaders, "--loaders-sig", policy, "-o", self.tpl)
        self.refuses("not a DER signature", "assemble", self.request, "--policy-sig", self.kernel, "--loaders-sig", loaders,
                     "-o", self.tpl)
        self.assertFalse(self.tpl.exists())
        self.configure(key=None)
        self.refuses("no KEYSTORE_TPM_POLICY_KEY", "assemble", self.request, *self.signatures(KEY), "-o", self.tpl)

    def test_release_commands_open_no_private_key(self):
        with patch.object(ta, "test_key", side_effect=AssertionError("a private key was read")):
            self.approve()
            self.assertEqual(self.cli("check", self.tpl, *self.files())[0], 0)

    def build(self, approval="", loaders=None):
        self.tpl.write_bytes(b"an earlier build's")
        return ["build", *self.files(*(loaders or [])), "--approval", approval, "--request", self.request, "-o", self.tpl]

    def test_build_signs_only_a_development_image(self):
        self.configure(key=ta.test_key(), dev=True)
        status, said = self.cli(*self.build())
        self.assertEqual(status, 0, said)
        ta.check(self.tpl.read_bytes(), ta.key_xy(ta.test_key().public_key()), PCR, bytes.fromhex(GOLDEN), [efi()[1]])
        self.configure(key=ta.test_key())
        self.refuses("is the TEST key", *self.build())
        self.assertFalse(self.tpl.exists())
        self.configure(key=None, dev=True)
        status, said = self.cli(*self.build())
        self.assertEqual((status, self.tpl.exists()), (0, False))
        self.assertIn("refuses the TPM keystore root", said)

    def test_build_of_a_release_needs_its_approval(self):
        for key in (KEY, None):
            self.configure(key=key)
            self.refuses("no signed TPM approval", *self.build())
            self.assertFalse(self.tpl.exists(), "an earlier approval stayed")
        self.configure()
        self.assertEqual((self.request / "loaders.msg").read_bytes(),
                         ta.loaders_message(bytes.fromhex(GOLDEN), [efi()[1]]))
        finished = self.dir / "signed.tpl"
        self.assertEqual(self.cli("assemble", self.request, *self.signatures(KEY), "-o", finished)[0], 0)
        self.assertEqual(self.cli(*self.build(finished))[0], 0)
        self.assertEqual(self.tpl.read_bytes(), finished.read_bytes())
        self.refuses("is not in the signed list", *self.build(finished, [self.shim]))
        self.assertFalse(self.tpl.exists())
        status, said = self.cli(*self.build("none"))
        self.assertEqual((status, self.tpl.exists()), (0, False))
        self.assertIn("WARNING", said)


if __name__ == "__main__":
    unittest.main()
