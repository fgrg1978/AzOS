#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""A disk rule whose tool fails leaves no disk behind, and the next make builds it whole (Makefile .DELETE_ON_ERROR).
Run: python3 tests/host/gate-tools-tests/test_half_made_disk.py"""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]

FAKE_MCOPY = """#!/bin/sh
[ -f "$FAKE_TOOL_FAIL" ] && { echo "mcopy: planted failure" >&2; exit 1; }
echo "$*" >> "$FAKE_TOOL_LOG"
"""


class HalfMadeDisk(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        work = Path(self.tmp.name)
        self.build = work / "out/build"
        self.build.mkdir(parents=True)
        tools = work / "bin"
        tools.mkdir()
        (tools / "mcopy").write_text(FAKE_MCOPY)
        (tools / "mcopy").chmod(0o755)
        self.fail_flag, self.log = work / "fail", work / "mcopy.log"
        self.cfg = work / "system.config"
        self.cfg.write_text("CONFIG_ARCH_RISCV64=y\n")
        self.inputs = [self.build / n for n in ("probe.img", "KERN_A.BIN", "KERN_A.SIG")]
        for f in self.inputs:
            f.write_bytes(b"\0" * 4096)
        self.target = self.build / "probe-signed.img"
        env = {k: v for k, v in os.environ.items() if k not in ("MAKEFLAGS", "MAKELEVEL", "MFLAGS")}
        env.update(AZOS_OUT=str(work / "out"), CARGO_NET_OFFLINE="true", PATH=f"{tools}:{env.get('PATH', '')}",
                   FAKE_TOOL_FAIL=str(self.fail_flag), FAKE_TOOL_LOG=str(self.log))
        self.env = env

    def tearDown(self):
        self.tmp.cleanup()

    def make(self):
        old = [a for f in self.inputs for a in ("-o", str(f))]
        return subprocess.run(["make", "-s", *old, f"KCONFIG_CONFIG={self.cfg}", f"SYSTEM_KCONFIG={self.cfg}",
                               str(self.target)], cwd=ROOT, env=self.env, capture_output=True, text=True)

    def test_a_failed_tool_leaves_no_disk_and_the_next_make_builds_it(self):
        self.fail_flag.touch()
        first = self.make()
        self.assertNotEqual(first.returncode, 0, first.stdout + first.stderr)
        self.assertIn("planted failure", first.stderr)
        self.assertFalse(self.target.exists(), "a failed recipe left " + self.target.name + " for the next make")
        self.fail_flag.unlink()
        second = self.make()
        self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
        self.assertTrue(self.target.exists())
        copied = self.log.read_text().splitlines()
        self.assertEqual([line.split()[-1] for line in copied], ["::KERN_A.BIN", "::KERN_A.SIG"])


if __name__ == "__main__":
    unittest.main()
