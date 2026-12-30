# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""`dhcp_capture.py`: a card that asked for no lease, or an address that came back, is no pass."""
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools/gate"))
import gate_rows  # noqa: E402

TOOL = Path(__file__).resolve().parents[3] / "tools/gate/dhcp_capture.py"
A, B, HOST = bytes.fromhex("525400123461"), bytes.fromhex("525400123462"), bytes.fromhex("525500000001")
CONFIGURED, LEASED, SERVER, NONE = (bytes(map(int, a.split("."))) for a in ("10.0.2.99", "10.0.2.15", "10.0.2.2", "0.0.0.0"))


def dhcp(kind, client, src, ip):
    bootp = bytes([1, 1, 6, 0]) + bytes(24) + client + bytes(206) + bytes([53, 1, kind, 255])
    ports = (68, 67) if src == client else (67, 68)
    udp = struct.pack(">HHHH", *ports, 8 + len(bootp), 0) + bootp
    head = bytes([0x45, 0]) + (20 + len(udp)).to_bytes(2, "big") + bytes([0, 0, 0, 0, 64, 17, 0, 0]) + ip + b"\xff" * 4
    return b"\xff" * 6 + src + b"\x08\x00" + head + udp


def arp(src, ip):
    return b"\xff" * 6 + src + b"\x08\x06" + bytes([0, 1, 8, 0, 6, 4, 0, 1]) + src + ip + bytes(6) + SERVER


def lease(client):
    return [dhcp(1, client, client, NONE), dhcp(5, client, HOST, SERVER), arp(client, LEASED)]


class DhcpCapture(unittest.TestCase):
    def why(self, *said):
        data = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65536, 1)
        for f in said:
            data += struct.pack("<IIII", 0, 0, len(f), len(f)) + f
        with tempfile.TemporaryDirectory() as d:
            cap = Path(d, "cap")
            cap.write_bytes(data)
            r = subprocess.run([sys.executable, str(TOOL), str(cap), "--configured", "10.0.2.99", A.hex(":"), B.hex(":")],
                               capture_output=True, text=True, check=False)
        self.assertEqual(r.stderr, "")
        self.assertEqual(r.returncode == 0, r.stdout == "")
        return r.stdout.strip()

    def test_two_leases_pass(self):
        # Until the lease the configured address is the guest's.
        self.assertEqual(self.why(arp(A, CONFIGURED), *lease(A), *lease(B)), "")

    def test_replaced_card_must_ask(self):
        self.assertEqual(self.why(*lease(A), arp(B, LEASED)), "no DISCOVER from the second card")
        self.assertEqual(self.why(arp(A, CONFIGURED)), "no DISCOVER from the first card")
        self.assertEqual(self.why(*lease(A), lease(B)[0]), "no lease for the second card")

    def test_configured_address_never_returns(self):
        for card in (A, B):
            self.assertIn("went back to 10.0.2.99", self.why(*lease(A), arp(card, CONFIGURED), *lease(B)))
        self.assertIn("went back", self.why(*lease(A), dhcp(3, A, A, CONFIGURED), *lease(B)))


UP = "[CFG] /fat/CONFIG.SIG v2 verified (counter 1) — loaded 9 entries\n[CFG] net: {} gw 10.0.2.2\n[compmgr] settled started=9\n"
SENT = "[DHCP] DISCOVER sent\n"
BOUND = SENT + "[DHCP] ACK: bound to 10.0.2.15  mask 255.255.255.0  gw 10.0.2.2\n"
KEPT = BOUND + "[NET-CLIENTS] DHCP lease kept: renewed at T1, rebound at T2\n"
OF_ITS_OWN, BUILT_IN = UP.format("10.0.2.99"), UP.format("10.0.2.15")


class LeaseUnsaid(unittest.TestCase):
    """`lease_unsaid_judge` on written consoles: a CONFIG.INI with no dhcp line."""

    def judge(self, want, console):
        rows = Path(__file__).resolve().parents[3] / "tools/gate/rows/net-stack.d/first_lease.sh"
        judge = gate_rows.functions(rows.read_text())["lease_unsaid_judge"][2]
        with tempfile.NamedTemporaryFile("w", suffix=".log", encoding="utf-8") as log:
            log.write(console)
            log.flush()
            run = subprocess.run(["bash", "-c", judge + '\nlease_unsaid_judge "$@"', "judge", log.name, want], capture_output=True, text=True)
        return run.stdout.strip()

    def test_a_machine_with_the_built_in_address_asks_and_keeps_its_lease(self):
        self.assertEqual(self.judge("pass", BUILT_IN + KEPT), "")
        for console, why in ((BUILT_IN, "sent no DISCOVER"), (BUILT_IN + SENT, "no lease was bound"), (BUILT_IN + BOUND, "nobody keeps"),
                             (OF_ITS_OWN + KEPT, "does not begin at 10.0.2.15"), (KEPT, "did not take its CONFIG.INI"),
                             (BUILT_IN + KEPT + "[FATAL] x\n", "the kernel stopped")):
            self.assertIn(why, self.judge("pass", console))

    def test_a_machine_with_an_address_of_its_own_asks_nobody(self):
        self.assertEqual(self.judge("canary", OF_ITS_OWN), "")
        for console, why in ((OF_ITS_OWN + SENT, "to ask for a lease asked"), (BUILT_IN, "does not begin at 10.0.2.99"),
                             (OF_ITS_OWN.replace("settled", "start"), "did not come up")):
            self.assertIn(why, self.judge("canary", console))


if __name__ == "__main__":
    unittest.main()
