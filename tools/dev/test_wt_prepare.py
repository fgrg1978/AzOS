#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Tests of the test-key block of tools/dev/wt_prepare.sh, run in a scratch git repo that holds
copies of the script and its key generator. No QEMU, no network."""
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = azos_tools.ROOT
STEMS = ("test", "test_module")
KEYS = sorted("%s_%s.bin" % (s, half) for s in STEMS for half in ("priv", "pub"))


class KeyBlock(unittest.TestCase):
    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp(prefix="wt-prepare-"))
        subprocess.run(["git", "init", "-q", self.d], check=True)
        for rel in ("tools/dev/wt_prepare.sh", "tools/sign/gen_test_key.py", "tools/lib/azos_tools.py"):
            os.makedirs(os.path.join(self.d, os.path.dirname(rel)), exist_ok=True)
            shutil.copy(os.path.join(ROOT, rel), os.path.join(self.d, rel))
        os.makedirs(os.path.join(self.d, "config"))
        for rel in ("config/Kconfig.userspace", ".config"):
            open(os.path.join(self.d, rel), "w").close()
        self.keys = os.path.join(self.d, "tools/keys")

    def tearDown(self):
        shutil.rmtree(self.d)

    def run_script(self):
        return subprocess.run(["bash", os.path.join(self.d, "tools/dev/wt_prepare.sh"), self.d],
                              capture_output=True, text=True)

    def key_bytes(self):
        out = {}
        for k in KEYS:
            with open(os.path.join(self.keys, k), "rb") as f:
                out[k] = f.read()
        return out

    def assert_lines(self, out, verb):
        for s in STEMS:
            self.assertIn("%-8s tools/keys/%s_priv.bin, %s_pub.bin" % (verb, s, s), out.splitlines())

    def test_creates_both_pairs_and_nothing_else(self):
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assert_lines(r.stdout, "created")
        self.assertEqual(sorted(os.listdir(self.keys)), KEYS)
        for k, data in self.key_bytes().items():
            self.assertEqual(len(data), 32, k)
            if k.endswith("_priv.bin"):
                self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.keys, k)).st_mode), 0o600, k)
        found = [os.path.join(p, f) for p, _, fs in os.walk(self.d) for f in fs if f.startswith("prod_")]
        self.assertEqual(found, [])

    def test_second_run_reuses_the_pairs(self):
        self.assertEqual(self.run_script().returncode, 0)
        before = self.key_bytes()
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assert_lines(r.stdout, "present")
        self.assertEqual(self.key_bytes(), before)

    def test_failing_generator_is_reported(self):
        with open(os.path.join(self.d, "tools/sign/gen_test_key.py"), "w") as f:
            f.write("import sys\nsys.exit('no key')\n")
        r = self.run_script()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assert_lines(r.stdout, "FAILED")


if __name__ == "__main__":
    unittest.main()
