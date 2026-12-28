#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The judge of the rows that run PTPD.ELF on a NIC queue (tools/gate/rows/net-drivers.sh, `nicq_ptp_judge`) on written consoles.
Run: python3 tests/host/gate-tools-tests/test_nicq_ptp_row.py"""
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools/gate"))
import gate_rows  # noqa: E402

ON = "[ptpd] domain 0, IEEE 1588 over Ethernet on the row's NIC queue ([52, 54, 00, 12, 34, 57]), stamped by the NIC\n"
MASTER = "[ptpd] following grandmaster [52, 54, 00]\n"
OFFSET = "[ptpd] offset -120 ns, round trip 900 ns, stamped {}: Slewed\n"
CARD, KERNEL = OFFSET.format("by the NIC"), OFFSET.format("at the driver")
ANSWERED, UNANSWERED = "Delay_Req 1 answered\n", "Delay_Req 1 left unanswered\n"


class NicqPtpJudge(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rows = (REPO / "tools/gate/rows/net-drivers.sh").read_text()
        cls.lib = re.search(r"^NIC_TRAP=.*$", rows, re.M)[0] + "\n" + gate_rows.functions(rows)["nicq_ptp_judge"][2]

    def judge(self, expect, log, peer=ANSWERED):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "log").write_text(log)
            Path(d, "peer").write_text(peer)
            run = subprocess.run(["bash", "-c", self.lib + '\nnicq_ptp_judge "$@"', "judge", f"{d}/log", f"{d}/peer", expect],
                                 capture_output=True, text=True, timeout=60)
        return run.stdout.strip()

    def test_an_offset_counts_with_the_cards_own_stamps(self):
        self.assertEqual(self.judge("PASS", ON + MASTER + CARD), "")
        self.assertEqual(self.judge("PASS", ON + MASTER + KERNEL + CARD), "")
        self.assertIn("none the card's", self.judge("PASS", ON + MASTER + KERNEL))
        self.assertIn("no offset", self.judge("PASS", ON + MASTER))
        self.assertIn("no Announce", self.judge("PASS", ON + CARD))
        self.assertIn("card's queue", self.judge("PASS", MASTER + CARD))
        self.assertIn("KERNEL PANIC", self.judge("PASS", ON + MASTER + CARD + "KERNEL PANIC\n"))

    def test_a_card_with_no_clock_leaves_the_kernels_stamps(self):
        self.assertEqual(self.judge("CLOCKLESS", ON + MASTER + KERNEL), "")
        self.assertIn("the stamp of a card with no clock", self.judge("CLOCKLESS", ON + MASTER + KERNEL + CARD))
        self.assertIn("no offset has the kernel's", self.judge("CLOCKLESS", ON + MASTER + CARD))

    def test_a_deaf_grandmaster_gives_no_offset(self):
        self.assertEqual(self.judge("CANARY", ON + MASTER, UNANSWERED), "")
        self.assertIn("did not bite", self.judge("CANARY", ON + MASTER + CARD, UNANSWERED))
        self.assertIn("no Delay_Req left", self.judge("CANARY", ON + MASTER, ""))


if __name__ == "__main__":
    unittest.main()
