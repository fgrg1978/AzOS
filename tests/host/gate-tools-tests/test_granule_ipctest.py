# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""What the ipctest rows of the 16 KiB and 64 KiB granules read in a log, without building or booting."""
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
ROWS = (REPO / "tools/gate/rows/mm.sh").read_text(encoding="utf-8")
CALLS = "[IPCTEST] all=1600 of 1600 OK\r\n"
SUMMARY = "[IPCTEST] 177 check(s) run\r\n"
PASSED = CALLS + SUMMARY + "[IPCTEST] ALL PASSED\r\n"


def why(log):
    body = re.search(r"^ipctest_why\(\) \{.*?^\}$", ROWS, re.S | re.M).group(0)
    with tempfile.NamedTemporaryFile("w", suffix=".log", newline="") as f:
        f.write(log)
        f.flush()
        run = subprocess.run(["bash", "-c", body + '\nipctest_why "$1"', "row", f.name], capture_output=True, text=True, check=True)
    return run.stdout.strip()


class GranuleIpctest(unittest.TestCase):
    def test_a_whole_run_has_nothing_to_say(self):
        self.assertEqual(why(PASSED), "")

    def test_a_short_phase_a_is_named(self):
        self.assertIn("phase A", why(PASSED.replace("all=1600", "all=1400")))

    def test_a_failed_check_is_named(self):
        failed = CALLS + "[IPCTEST]  FAIL  C/window addresses reused every cycle rc=1\r\n" + SUMMARY
        self.assertEqual(why(failed + "[IPCTEST] ALL PASSED\r\n"),
                         "1 check(s) failed: [IPCTEST]  FAIL  C/window addresses reused every cycle rc=1")

    def test_a_run_cut_before_its_summary_is_named(self):
        self.assertIn("summary", why(CALLS))

    def test_both_granules_have_a_row(self):
        for size in (16, 64):
            label = f"ipctest, granule {size} KiB (arm)"
            self.assertIn(f'par "{label}" aarch64_granule_row "{label}" {size} ipctest\n', ROWS)


if __name__ == "__main__":
    unittest.main()
