# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Host tests of tools/sign/companion_pin_provision.py.  Run: python3 tests/host/gate-tools-tests/test_companion_pin_provision.py"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../.."))
sys.path.insert(0, os.path.join(ROOT, "tools/sign"))
sys.path.insert(0, os.path.join(ROOT, "tools/lib"))
import companion_pin_provision  # noqa: E402
import azos_records  # noqa: E402  (on the path since the import above)

TOOL = os.path.join(ROOT, "tools/sign/companion_pin_provision.py")
VECTORS = os.path.join(ROOT, "tests/host/aead-link-tests/vectors.json")


def vectors():
    with open(VECTORS, encoding="utf-8") as f:
        return json.load(f)


def provision(d, *args):
    """Run the tool on a blank image with the vectors' seed; the process and the image path."""
    seed, image = os.path.join(d, "seed"), os.path.join(d, "disk.img")
    with open(seed, "wb") as f:
        f.write(bytes.fromhex(vectors()["board_seed"]))
    with open(image, "wb") as f:
        f.truncate(4 * 1024 * 1024)
    return subprocess.run([sys.executable, TOOL, image, seed, *args], capture_output=True, text=True, check=False), image


class RobotPin(unittest.TestCase):
    def test_pin_is_the_one_the_robot_shows(self):
        """The Rust vector (`aead-link-tests::ik_vector`) holds the pin of `Use::RobotStatic` for this seed."""
        v = vectors()
        self.assertEqual(companion_pin_provision.robot_pin(bytes.fromhex(v["board_seed"])).hex(), v["robot_pin"])

    def test_tool_writes_the_pin(self):
        with tempfile.TemporaryDirectory() as d:
            pin = os.path.join(d, "pin")
            r, _ = provision(d, "--robot-pin-out", pin)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(pin, encoding="ascii") as f:
                self.assertEqual(f.read(), vectors()["robot_pin"] + "\n")

    def test_tool_prints_the_pin_to_pair(self):
        with tempfile.TemporaryDirectory() as d:
            r, _ = provision(d, "--robot-pin-out", "-")
            self.assertEqual(r.stdout, vectors()["robot_pin"] + "\n")


class UserCode(unittest.TestCase):
    def test_the_code_is_the_one_the_kernel_asks_for(self):
        """The Rust half (`logind-tests::enrolment::label_code_is_the_kernels`) pins the same text for this seed."""
        self.assertEqual(companion_pin_provision.user_code(b"\x42" * 32), "NKQ4-088T-KD0B")

    def test_tool_writes_the_code_and_not_beside_the_seed(self):
        with tempfile.TemporaryDirectory() as d:
            r, _ = provision(d, "--user-code-out", "-")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout, companion_pin_provision.user_code(bytes.fromhex(vectors()["board_seed"])) + "\n")
            r, _ = provision(d)
            self.assertEqual(r.stdout, "", "the code is printed only when asked for")


class NobodyYet(unittest.TestCase):
    def test_seal_is_the_one_the_kernel_uses(self):
        """The Rust half (`logind-tests::enrolment::label_code_is_the_kernels`) pins the same key for this seed."""
        c = companion_pin_provision
        self.assertEqual(c.hkdf(c.FIRST_USER_LABEL, c.derive(b"\x42" * 32, b"keystore"), b"seal").hex(), "a8c72277878cf22958b142ef3ecb2ca023901fff3d3befc3708a5fbdf550f9b4")

    def test_record_is_the_one_the_kernel_opens(self):
        """The Rust half (`syscall-tests::keys_guards::first_user::provisioning_and_kernel_agree`) pins the same tag."""
        self.assertEqual(companion_pin_provision.nobody_record(b"\x42" * 32)[-32:].hex(), "940222642f43e12c49ec648bae6957d8781cf9a6aadf25de43685757c5c2e273")

    def test_provisioning_says_nobody_yet_and_a_new_device_id_keeps_it(self):
        with tempfile.TemporaryDirectory() as d:
            r, image = provision(d)
            self.assertEqual(r.returncode, 0, r.stderr)
            want = companion_pin_provision.nobody_record(bytes.fromhex(vectors()["board_seed"]))
            self.assertEqual(len(want), 92)
            with open(image, "r+b") as f:
                self.assertEqual(f.read().count(want), 2, "the device sector is kept twice")
                sectors = f.tell() // 512
                f.seek(11)  # a FAT32 volume that ends before the tail
                f.write((512).to_bytes(2, "little"))
                f.seek(32)
                f.write((sectors - azos_records.TAIL_SECTORS).to_bytes(4, "little"))
                f.seek(510)
                f.write(b"\x55\xaa")
            tool = os.path.join(ROOT, "tools/sign/device_provision.py")
            subprocess.run([sys.executable, tool, image], capture_output=True, check=True)
            with open(image, "rb") as f:
                self.assertEqual(f.read().count(want), 2)
                sector, _ = azos_records.read_pair(f, sectors - azos_records.TAIL_SECTORS, azos_records.DEVICE_COPIES)
            self.assertEqual((sector[:4], sector[128:128 + len(want)]), (b"KDEV", want))


class RandomSeed(unittest.TestCase):
    def test_each_run_is_another_device(self):
        codes = set()
        for _ in range(2):
            with tempfile.TemporaryDirectory() as d:
                image = os.path.join(d, "disk.img")
                with open(image, "wb") as f:
                    f.truncate(1024 * 1024)
                r = subprocess.run([sys.executable, TOOL, image, "random", "--user-code-out", "-"],
                                   capture_output=True, text=True, check=True)
                with open(image, "rb") as f:
                    data = f.read()
                seed = data[data.index(b"KLNK") + 5:][:32]
                self.assertEqual(r.stdout, companion_pin_provision.user_code(seed) + "\n")
                codes.add(r.stdout)
        self.assertEqual(len(codes), 2)


class NothingSharedLeaves(unittest.TestCase):
    def test_tool_has_no_companion_key(self):
        self.assertFalse(hasattr(companion_pin_provision, "companion_key"))
        with tempfile.TemporaryDirectory() as d:
            r, _ = provision(d, "--companion-out", os.path.join(d, "key"))
            self.assertNotEqual(r.returncode, 0)
            self.assertFalse(os.path.exists(os.path.join(d, "key")))

    def test_only_the_seed_and_the_device_sector_are_written(self):
        with tempfile.TemporaryDirectory() as d:
            r, image = provision(d)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(image, "rb") as f:
                data = f.read()
            sectors = [i for i in range(0, len(data), 512) if any(data[i:i + 512])]
            self.assertEqual([(s - sectors[0]) // 512 for s in sectors], [0, *azos_records.DEVICE_COPIES])


if __name__ == "__main__":
    unittest.main()
