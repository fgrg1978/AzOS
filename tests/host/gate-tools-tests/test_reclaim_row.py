#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
import signal
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, mock_open, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools/gate"))
import reclaim_row as row  # noqa: E402


REFUSAL = "[MM] boot refused: 127 MiB RAM below minimum 128 MiB (BOOT_MIN_RAM_MIB)"
CONSOLE = REFUSAL + "\r\n"
CONFIG = "CONFIG_RAM_SIZE=130\nCONFIG_BOOT_MIN_RAM_MIB=128\n"


class ReclaimRow(unittest.TestCase):
    def test_refusal_stops_polling(self):
        proc = Mock(pid=42)
        proc.poll.return_value = None
        with (
            patch.dict(row.os.environ, clear=True),
            patch("builtins.open", mock_open(read_data=CONSOLE.encode())),
            patch.object(row.subprocess, "Popen", return_value=proc) as start,
            patch.object(row.time, "monotonic", side_effect=[0, 0, 2]),
            patch.object(row.time, "sleep") as sleep,
            patch.object(row.os, "killpg") as kill,
        ):
            console, refusal = row.boot("repo", {}, "X86_64_SELECT=", "", "tcg", "log", 2, ram_mib=128)
        self.assertIn("QEMU_RAM=128M", start.call_args.args[0])
        self.assertEqual((console, refusal), (CONSOLE, REFUSAL))
        sleep.assert_not_called()
        kill.assert_called_once_with(proc.pid, signal.SIGKILL)
        proc.wait.assert_called_once_with()

    def test_canary_requires_live_refusal(self):
        for refusal, expected in ((REFUSAL, 0), (None, 1), (REFUSAL.replace("128", "129"), 1)):
            with (
                self.subTest(refusal=refusal),
                patch.dict(row.os.environ, {"AZOS_OUT": "out"}, clear=True),
                patch.object(row.os, "makedirs"),
                patch("builtins.open", mock_open(read_data=CONFIG)),
                patch.object(row.subprocess, "run", return_value=Mock(returncode=0)),
                patch.object(row, "boot", return_value=(CONSOLE, refusal)) as boot,
                patch("builtins.print"),
            ):
                self.assertEqual(row.run("x86_64", "ram-floor-canary"), expected)
                self.assertEqual(boot.call_args.kwargs["ram_mib"], 128)


if __name__ == "__main__":
    unittest.main()
