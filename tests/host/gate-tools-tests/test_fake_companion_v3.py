# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Host tests of the companion link v3 peers (tools/gate/fake_companion.py, link_peer.py, link_v3.py).

Run: python3 tests/host/gate-tools-tests/test_fake_companion_v3.py

The handshake is checked against the Rust vectors (tests/host/aead-link-tests/vectors.json); each
mutation test breaks one thing the peers rely on and wants the self-test red. They need the optional
AzOSRobotBrain repo and skip without it (a skip proves nothing).
"""
import os
import re
import socket
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../.."))
sys.path.insert(0, os.path.join(ROOT, "tools/lib"))
import azos_tools  # noqa: E402

FAKE = os.path.join(ROOT, "tools/gate/fake_companion.py")
HAVE_COMPANION = azos_tools.companion_dir() is not None

if HAVE_COMPANION:
    import fake_companion  # noqa: E402
    import link_v3  # noqa: E402


@unittest.skipUnless(HAVE_COMPANION, "AzOSRobotBrain not found (set AZOS_COMPANION_DIR)")
class LinkV3Peer(unittest.TestCase):
    def test_selftest_is_green(self):
        fake_companion.selftest_link()

    def test_cli_selftest(self):
        r = subprocess.run([sys.executable, FAKE, "--selftest"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_print_pin_is_the_vectors_companion_pin(self):
        import json
        with open(link_v3.VECTORS, encoding="utf-8") as f:
            v = json.load(f)
        r = subprocess.run([sys.executable, FAKE, "--print-pin"], capture_output=True, text=True, check=True)
        self.assertEqual(r.stdout.strip(), v["companion_pin"])

    def test_v2_prologue_is_red(self):
        keep = link_v3.PROLOGUE
        link_v3.PROLOGUE = b"azos-companion-link-v2" + bytes([link_v3.sc_mod.PATTERN_IK])
        try:
            with self.assertRaises(AssertionError):
                fake_companion.selftest_link()
        finally:
            link_v3.PROLOGUE = keep

    def test_xx_pattern_is_red(self):
        keep = link_v3.PROLOGUE
        link_v3.PROLOGUE = b"azos-companion-link-v3" + bytes([link_v3.sc_mod.PATTERN_XX])
        try:
            with self.assertRaises(AssertionError):
                fake_companion.selftest_link()
        finally:
            link_v3.PROLOGUE = keep

    def test_accepting_any_robot_is_red(self):
        keep = link_v3.IkChannel

        class AnyRobot(keep):
            def __init__(self, *a, **k):
                super().__init__(*a, **k)
                self._expect_remote = None

        link_v3.IkChannel = AnyRobot
        try:
            with self.assertRaises(AssertionError):
                fake_companion.selftest_link()
        finally:
            link_v3.IkChannel = keep

    def test_wrong_companion_pin_is_red(self):
        keep = fake_companion.companion_pin
        fake_companion.companion_pin = lambda sk=fake_companion.COMPANION_SK: bytes(32)
        try:
            with self.assertRaises(AssertionError):
                fake_companion.selftest_link()
        finally:
            fake_companion.companion_pin = keep

    def test_pin_file_wrong_length_is_refused(self):
        with self.assertRaises(link_v3.LinkSetupError):
            link_v3.parse_pin("00" * 31, "a pin")
        with self.assertRaises(link_v3.LinkSetupError):
            link_v3.parse_pin("zz" * 32, "a pin")


@unittest.skipUnless(HAVE_COMPANION, "AzOSRobotBrain not found (set AZOS_COMPANION_DIR)")
class PeerModes(unittest.TestCase):
    """The modes the gate rows run, with the kernel's role played in memory."""

    def start(self, *mode):
        m = link_v3.sc_mod
        self.robot_sk = os.urandom(m.DH_LEN)
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        pin = os.path.join(self.dir.name, "robot.pin")
        with open(pin, "w", encoding="ascii") as f:
            f.write(m.public_key(self.robot_sk).hex() + "\n")
        self.proc = subprocess.Popen([sys.executable, FAKE, *mode, "--robot-pin", pin, "--port", "0"],
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.addCleanup(self.stop)
        for line in self.proc.stdout:
            found = re.search(r"listening on [0-9.]+:(\d+)|serving on [0-9.]+:(\d+)", line)
            if found:
                return int(found.group(1) or found.group(2))
        self.fail("the peer never said which port it listens on")

    def stop(self):
        self.proc.kill()
        self.proc.wait()
        self.proc.stdout.close()

    def dial(self, port, robot_sk=None):
        m = link_v3.sc_mod
        chan = link_v3.IkChannel(robot_sk or self.robot_sk, fake_companion.companion_pin(), is_initiator=True)
        sock = socket.create_connection(("127.0.0.1", port), timeout=10)
        sock.sendall(chan.start_handshake())
        head = link_v3._recv_exact(sock, m.FRAME_HEAD)
        chan.handle_handshake(head + link_v3._recv_exact(sock, m.handshake_frame_size(head) - m.FRAME_HEAD))
        self.assertTrue(chan.is_established)
        return sock, chan

    def open_one(self, sock, chan):
        head = link_v3._recv_exact(sock, link_v3.sc_mod.FRAME_HEAD)
        size = chan.frame_size(head)
        return chan.open_frame(head + link_v3._recv_exact(sock, size - len(head)))

    def test_serve_answers_a_sensor_packet_with_an_actuator_command(self):
        port = self.start("--serve", "--duration", "8")
        sock, chan = self.dial(port)
        sock.sendall(chan.seal_message(fake_companion.build_packet(0x01, bytes(8))))
        _kind, frame = self.open_one(sock, chan)
        self.assertEqual(frame, fake_companion.build_packet(fake_companion.PKT_ACTUATOR,
                                                            fake_companion.actuator_payload(60, 60)))
        sock.close()

    def test_serve_refuses_a_robot_that_is_not_pinned(self):
        port = self.start("--serve", "--duration", "8")
        sock = socket.create_connection(("127.0.0.1", port), timeout=10)
        stranger = link_v3.IkChannel(os.urandom(32), fake_companion.companion_pin(), is_initiator=True)
        sock.sendall(stranger.start_handshake())
        sock.settimeout(10)
        self.assertEqual(sock.recv(4096), b"", "the peer answered a robot it does not pin")
        sock.close()

    def test_lying_script_arrives_sealed(self):
        port = self.start("--gap", "0.05")
        sock, chan = self.dial(port)
        types = []
        sock.settimeout(10)
        for _ in range(5):
            _kind, frame = self.open_one(sock, chan)
            types.append(frame[2])
        self.assertEqual(types, [fake_companion.PKT_SEMANTIC_LEVEL, fake_companion.PKT_SEMANTIC_LEVEL,
                                 fake_companion.PKT_DEGRADE, fake_companion.PKT_LINK_STATE,
                                 fake_companion.PKT_UNKNOWN_PROBE])
        sock.close()

    def test_robot_pin_from_the_wrong_file_is_a_clear_error(self):
        r = subprocess.run([sys.executable, FAKE, "--serve", "--robot-pin", "/nonexistent/robot.pin"],
                           capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("robot pin", r.stderr + r.stdout)

    def test_a_mode_without_a_pin_source_is_refused(self):
        r = subprocess.run([sys.executable, FAKE, "--serve"], capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--robot-pin", r.stderr + r.stdout)


if __name__ == "__main__":
    unittest.main()
