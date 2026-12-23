#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""gate_tier.sh runs every python3 of the tier, the output-root lookup included, under the one interpreter
tools/build/pick_python.sh accepts, not the first python3 on PATH; an AZOS_PYTHON the caller sets wins.
Run: python3 tests/host/gate-tools-tests/test_gate_tier_python.py"""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]

STUB = """#!/bin/sh
echo "{name} $*" >>"$PYLOG"
case "$1" in *python_ok.py) exit {probe} ;; esac
exec '{real}' "$@"
"""


class GateTierPython(unittest.TestCase):
    def stub(self, path, name, probe):
        path.write_text(STUB.format(name=name, probe=probe, real=sys.executable))
        path.chmod(0o755)

    def run_tier(self, azos_python=None):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "bin").mkdir()
            (d / "home").mkdir()
            self.stub(d / "bin/python3", "first", 1)
            self.stub(d / "bin/python3.14", "accepted", 0)
            self.stub(d / "chosen", "chosen", 0)
            env = {"PATH": f"{d / 'bin'}:/usr/bin:/bin", "HOME": str(d / "home"), "PYLOG": str(d / "log"),
                   "GATE_DRY": "1", "BUILDQ": "0", "GATE_BASE": "HEAD", "KCONFIG_CONFIG": str(d / "unused.config")}
            if azos_python:
                env["AZOS_PYTHON"] = str(d / azos_python)
            run = subprocess.run(["bash", str(REPO / "tools/gate/gate_tier.sh"), "n0"], cwd=REPO, env=env,
                                 text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("host suites:", run.stdout)
            calls = (d / "log").read_text().splitlines()
        return [c for c in calls if not c.split(" ", 2)[1].endswith("python_ok.py")]

    def ran(self, calls, script):
        return sorted({c.split(" ", 1)[0] for c in calls if script in c})

    def test_the_tier_runs_the_accepted_interpreter(self):
        calls = self.run_tier()
        self.assertEqual(self.ran(calls, "tools/lib/out_dir.py"), ["accepted"], calls)
        self.assertEqual(self.ran(calls, "tools/gate/rows_for_diff.py"), ["accepted"], calls)
        self.assertEqual([c for c in calls if c.startswith("first ")], [], calls)

    def test_an_explicit_azos_python_wins(self):
        calls = self.run_tier("chosen")
        self.assertEqual(self.ran(calls, "tools/lib/out_dir.py"), ["chosen"], calls)
        self.assertEqual(self.ran(calls, "tools/gate/rows_for_diff.py"), ["chosen"], calls)
        self.assertEqual([c for c in calls if not c.startswith("chosen ")], [], calls)


if __name__ == "__main__":
    unittest.main()
