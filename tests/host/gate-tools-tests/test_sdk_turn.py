# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""One build of an SDK directory at a time, and a killed build does not leave the next one waiting."""

import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
TAKE = "import sys; sys.path[:0] = [sys.argv[1]]; import sdk_build, time\nwith sdk_build.turn(sys.argv[2]):\n    print('in', flush=True); time.sleep(float(sys.argv[3]))"


def take(out, seconds):
    return subprocess.Popen([sys.executable, "-B", "-c", TAKE, str(ROOT / "tools/build"), out, str(seconds)], stdout=subprocess.PIPE, text=True)


class Turn(unittest.TestCase):
    def test_killed_build_gives_its_turn_back(self):
        with tempfile.TemporaryDirectory() as out:
            with take(out, 10) as first:
                self.assertEqual(first.stdout.readline(), "in\n")
                os.kill(first.pid, signal.SIGKILL)
            with take(out, 0) as second:
                self.assertEqual(second.communicate(timeout=20)[0], "in\n")

    def test_second_build_waits_its_turn(self):
        with tempfile.TemporaryDirectory() as out, take(out, 10) as first:
            self.assertEqual(first.stdout.readline(), "in\n")
            with take(out, 0) as second:
                with self.assertRaises(subprocess.TimeoutExpired):
                    second.communicate(timeout=2)
                first.kill()
                self.assertEqual(second.communicate(timeout=20)[0], "in\n")


if __name__ == "__main__":
    unittest.main()
