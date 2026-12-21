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


class NothingSharedLeaves(unittest.TestCase):
    def test_tool_has_no_companion_key(self):
        self.assertFalse(hasattr(companion_pin_provision, "companion_key"))
        with tempfile.TemporaryDirectory() as d:
            r, _ = provision(d, "--companion-out", os.path.join(d, "key"))
            self.assertNotEqual(r.returncode, 0)
            self.assertFalse(os.path.exists(os.path.join(d, "key")))

    def test_only_the_seed_sector_is_written(self):
        with tempfile.TemporaryDirectory() as d:
            r, image = provision(d)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(image, "rb") as f:
                data = f.read()
            sectors = [i for i in range(0, len(data), 512) if any(data[i:i + 512])]
            self.assertEqual(len(sectors), 1)


if __name__ == "__main__":
    unittest.main()
