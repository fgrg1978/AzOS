#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The encrypted companion link, end to end, against a booted kernel.

`link auth accepts valid key` shows the key loads. This peer runs what follows
it on the kernel's own companion link: a handshake, sealed frames both ways, a
rekey in each direction, and a tampered frame the kernel must close on. The crypto is AzOSRobotBrain's
`secure_channel.py`, imported from the sibling repo — nothing here restates it
— and the companion-protocol framing is `fake_companion.py`'s, which its `--selftest`
pins against `companion_protocol.rs`.

Listens where the kernel dials (CONFIG.INI `behavior_server_ip:port`, which the
standard image sets to 10.0.2.2:9000 — SLIRP maps that to this host), accepts,
and runs the companion-side (responder) handshake: the kernel dials and speaks
first. The link is Noise_IK (v3) only: this peer holds the static key the
kernel's signed topology pins (`noise_pk` of its `[peer.companion]` row; the
image must carry that row, and `--print-pin` gives the key to put there), and
accepts only the robot static key that the image's board seed derives. That robot
pin is read out of the image the kernel boots (`::ROBOT.PIN`, with mtools, written
by `tools/sign/companion_pin_provision.py --robot-pin-out`): the Makefile draws the seed
from /dev/urandom and keeps no other copy, so the image is the only source.
Every message is one companion-protocol frame: the session is the only layer.

Phases, each ending in a `[link-peer] phase N done` line for
`tools/gate/ci_check.sh` (`link: encrypted end to end`):

  1. open a sealed SensorPacket from the kernel;
  2. send sealed ActuatorCmd drive frames, which the kernel applies to both
     wheels (`[ACTSMOKE] kernel motor id=N duty=60` under `actuation-smoke`);
  3. force a companion-side rekey — the next seal starts with a rekey frame — seal
     PKT_ESTOP behind it, then keep driving. As with `fake_companion.py
     --kernel-estop`, the drive frames after the stop are what the gate asserts
     on: a latch is visible from outside only as later commands that move no
     wheel, and every one of them is sealed under the new generation;
  4. keep opening kernel frames after the companion's REKEY, and after at least
     one kernel REKEY (a `link-rekey-smoke` kernel rekeys every few seconds);
  5. send one frame with a flipped ciphertext bit; the kernel must close (there
     is no REJECT frame), dial again, and complete a second handshake whose
     session id differs from the first.

The robot sends its camera frames on this same connection (the engine's
`PKT_CAMERA`, at most one per `COMPANION_CAMERA_PERIOD_MS`), so phase 4 also waits
for a sealed camera frame among the control frames.

Any failure prints `[link-peer] FAIL <what>` and exits non-zero; a complete
script ends with `[link-peer] PASS`.
"""

from __future__ import annotations

import argparse
import os
import select
import socket
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import link_v3  # noqa: E402  (exits 4 without the optional companion repo)
import fake_companion  # noqa: E402

try:
    import protocol as companion_protocol  # noqa: E402
except ImportError as e:
    print(f"[link-peer] FAIL import — AzOSRobotBrain is not importable from {link_v3.COMPANION_DIR}: {e}",
          flush=True)
    sys.exit(4)

COMPANION_DIR = link_v3.COMPANION_DIR
sc_mod = link_v3.sc_mod
SC = link_v3.SC
IkChannel = link_v3.IkChannel
COMPANION_SK = fake_companion.COMPANION_SK
# ActuatorCmd both wheels at 60 %, the frame `fake_companion.py --kernel-estop` drives with.
DRIVE = fake_companion.actuator_payload(60, 60)


def say(msg: str) -> None:
    print(f"[link-peer] {msg}", flush=True)


class PeerFailure(Exception):
    """A step the kernel did not complete; the message names it."""


def load_robot_pin(image: str) -> bytes:
    try:
        return link_v3.robot_pin_from_image(image)
    except link_v3.LinkSetupError as e:
        raise PeerFailure(f"key — {e}") from None


class Link:
    """One TCP connection to the kernel and the encrypted-link session on it."""

    def __init__(self, conn, static_key: bytes, robot_pin: bytes) -> None:
        self.conn = conn
        # The kernel dials, so this side is the Noise responder.
        self.sc = IkChannel(static_key, robot_pin)
        self._buf = bytearray()
        self.eof = False
        self.kernel_rekeys = 0
        self.messages = 0
        self.sensors = 0
        self.since_kernel_rekey = 0
        self.since_companion_rekey = -1  # counts from the companion's REKEY
        self.dropped = 0
        self.types: dict = {}

    # ── Handshake ──────────────────────────────────────────────────────

    def handshake(self, timeout: float) -> str:
        """Companion-side (responder) handshake; returns the session id as hex."""
        self.conn.settimeout(timeout)
        try:
            link_v3.responder_handshake(self.conn, self.sc)
        except link_v3.HandshakeFailure as e:
            raise PeerFailure(f"handshake — {e}") from None
        self.conn.settimeout(10.0)
        return self.sc.session_id.hex()

    # ── Receive ────────────────────────────────────────────────────────

    def feed(self, data: bytes) -> None:
        """Open every whole frame in the stream so far."""
        self._buf += data
        head = sc_mod.FRAME_HEAD
        while len(self._buf) >= head:
            try:
                size = self.sc.frame_size(bytes(self._buf[:head]))
            except sc_mod.LinkViolation as e:
                raise PeerFailure(f"kernel frame header refused: {e}") from None
            if len(self._buf) < size:
                return
            frame = bytes(self._buf[:size])
            del self._buf[:size]
            try:
                kind, payload = self.sc.open_frame(frame)
            except sc_mod.LinkViolation as e:
                raise PeerFailure(f"kernel frame refused: {e}") from None
            if kind == SC.RECORD_REKEY:
                self.kernel_rekeys += 1
                self.since_kernel_rekey = 0
                continue
            self._message(payload)

    def _message(self, frame: bytes) -> None:
        parsed = companion_protocol.parse_packet(frame)
        if parsed is None:
            self.dropped += 1
            return
        ptype, payload = parsed
        if ptype == companion_protocol.SENSOR_PACKET:
            try:
                companion_protocol.SensorPacket.from_bytes(payload)
            except ValueError as e:
                raise PeerFailure(f"SensorPacket refused by the companion's parser: {e}") from None
            self.sensors += 1
        self.types[ptype] = self.types.get(ptype, 0) + 1
        self.messages += 1
        self.since_kernel_rekey += 1
        if self.since_companion_rekey >= 0:
            self.since_companion_rekey += 1

    def pump(self, seconds: float) -> None:
        """Read and open what the kernel sends for up to `seconds`."""
        deadline = time.monotonic() + seconds
        while not self.eof:
            left = deadline - time.monotonic()
            if left <= 0:
                return
            ready, _, _ = select.select([self.conn], [], [], left)
            if not ready:
                return
            try:
                data = self.conn.recv(65536)
            except OSError:
                data = b""
            if not data:
                self.eof = True
                return
            self.feed(data)

    def wait_for(self, cond, timeout: float, what, *, end_ok: bool = False) -> None:
        """Pump until `cond()`; the session ending first is a failure unless
        `end_ok`. `what` names the wait, or is a callable that names it at the
        moment of failure (for counts)."""
        deadline = time.monotonic() + timeout
        while not cond():
            label = what() if callable(what) else what
            if not end_ok and self.eof:
                raise PeerFailure(f"{label} — kernel closed the connection")
            if time.monotonic() >= deadline:
                raise PeerFailure(f"{label} — not within {timeout:.0f}s")
            self.pump(min(0.25, max(0.0, deadline - time.monotonic())))

    # ── Send ───────────────────────────────────────────────────────────

    def send(self, ptype: int, payload: bytes, *, rekey: bool = False,
             tamper: bool = False) -> None:
        if rekey:
            self.sc.request_rekey()
        generation = self.sc.tx_generation
        wire = self.sc.seal_message(fake_companion.build_packet(ptype, payload))
        if rekey:
            # The seal starts with an empty-message frame: a bare tag.
            if (len(wire) < 2 * sc_mod.FRAME_OVERHEAD
                    or wire[:sc_mod.FRAME_HEAD] != sc_mod.TAG_LEN.to_bytes(sc_mod.FRAME_HEAD, "big")
                    or self.sc.tx_generation != generation + 1):
                raise PeerFailure("companion REKEY — the seal did not start with a rekey frame")
            self.since_companion_rekey = 0
        if tamper:
            flipped = bytearray(wire)
            flipped[-1 - sc_mod.TAG_LEN] ^= 0x01  # a ciphertext byte of the last frame
            wire = bytes(flipped)
        try:
            self.conn.sendall(wire)
        except OSError as e:
            raise PeerFailure(f"send failed: {e}") from None

    def drive(self, seconds: float, gap: float, what: str) -> int:
        """Drive frames every `gap` for `seconds`, opening kernel records in
        between. Never stop reading: an undrained socket backs TCP up, and
        that looks exactly like a kernel transport fault."""
        sent = 0
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            self.send(fake_companion.PKT_ACTUATOR, DRIVE)
            sent += 1
            self.pump(gap)
            if self.eof:
                raise PeerFailure(f"{what} — kernel closed the connection after {sent} frames")
        return sent


def accept(srv, n: int, wait: float, static_key: bytes, robot_pin: bytes, timeout: float):
    srv.settimeout(wait)
    try:
        conn, addr = srv.accept()
    except socket.timeout:
        if n == 1:
            raise PeerFailure(f"no-robot — nothing connected within {wait:.0f}s") from None
        raise PeerFailure(
            f"phase 5 — no second connection within {wait:.0f}s after the close") from None
    say(f"robot connected from {addr[0]} (connection {n})")
    link = Link(conn, static_key, robot_pin)
    sid = link.handshake(timeout)
    say(f"session {n} established sid={sid}")
    return link, sid


def non_camera_types(link) -> list:
    """Packet types other than CAMERA_FRAME that `link` opened."""
    return sorted(t for t in link.types if t != companion_protocol.CAMERA_FRAME)


def run(args) -> None:
    robot_pin = load_robot_pin(args.image)
    static_key = bytes.fromhex(args.noise_sk) if args.noise_sk else COMPANION_SK
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.host, args.port))
    srv.listen(2)
    say(f"listening on {args.host}:{srv.getsockname()[1]} (robot pin from {args.image})")

    link, sid1 = accept(srv, 1, args.wait, static_key, robot_pin, args.phase_timeout)

    # Phase 1 — the kernel's first records open under the session keys.
    link.wait_for(lambda: link.sensors >= 1, args.phase_timeout, "phase 1: SensorPacket")
    say(f"phase 1 done: SensorPacket opened ({link.messages} kernel messages)")

    # Phase 2 — commands the kernel acts on.
    sent = link.drive(args.drive_s, args.gap, "phase 2")
    say(f"phase 2 done: {sent} sealed ActuatorCmd drive frames")

    # Phase 3 — companion REKEY, PKT_ESTOP behind it, then keep asking.
    link.send(fake_companion.PKT_ESTOP, bytes([0]), rekey=True)
    say(f"companion REKEY sent: tx generation {link.sc.tx_generation}, PKT_ESTOP sealed after it")
    after = link.drive(args.after_s, args.gap, "phase 3")
    say(f"phase 3 done: {after} drive frames after the e-stop, "
        f"tx generation {link.sc.tx_generation}")

    # Phase 4 — the kernel→companion direction across both rekeys.
    link.wait_for(
        lambda: link.kernel_rekeys >= 1 and link.since_kernel_rekey >= 1
        and link.since_companion_rekey >= 1,
        args.phase_timeout,
        lambda: (f"phase 4: a kernel REKEY followed by an opened record (kernel_rekeys="
                 f"{link.kernel_rekeys}, after_kernel_rekey={link.since_kernel_rekey}, "
                 f"after_companion_rekey={link.since_companion_rekey})"),
    )
    say(f"phase 4 done: kernel_rekeys={link.kernel_rekeys} "
        f"rx_generation={link.sc.rx_generation} "
        f"after_kernel_rekey={link.since_kernel_rekey} "
        f"after_companion_rekey={link.since_companion_rekey}")
    link.wait_for(lambda: link.types.get(companion_protocol.CAMERA_FRAME, 0) >= 1,
                  args.phase_timeout, "phase 4: a sealed camera frame on the control connection")
    say(f"camera frames on the control connection: {link.types[companion_protocol.CAMERA_FRAME]}")

    # Phase 5 — a tampered frame ends the session; a new one replaces it.
    link.send(fake_companion.PKT_ACTUATOR, DRIVE, tamper=True)
    say("tampered frame sent (one ciphertext bit flipped)")
    link.wait_for(lambda: link.eof, args.phase_timeout,
                  "phase 5: close after the tampered frame", end_ok=True)
    say("kernel closed the connection (no REJECT frame exists: a violation just closes)")
    link.conn.close()

    link2, sid2 = accept(srv, 2, args.reconnect_wait, static_key, robot_pin, args.phase_timeout)
    if sid2 == sid1:
        raise PeerFailure(f"phase 5 — second session reused session id {sid1}")
    link2.wait_for(lambda: link2.sensors >= 1, args.phase_timeout,
                   "phase 5: SensorPacket on the second session")
    say(f"phase 5 done: close, second session sid={sid2} differs from sid={sid1}")
    link2.pump(2.0)  # let the kernel log what it received before teardown
    link2.conn.close()
    srv.close()
    say("PASS")


# ── Selftest ───────────────────────────────────────────────────────────────


class _Wire:
    """A connection stand-in that records what `Link` writes."""

    def __init__(self) -> None:
        self.sent: list = []

    def sendall(self, data: bytes) -> None:
        self.sent.append(bytes(data))

    def settimeout(self, _t) -> None:
        pass


def _open_all(chan, data: bytes) -> list:
    """The kernel's view: every frame in `data`, opened in order."""
    out, off = [], 0
    while off < len(data):
        size = chan.frame_size(data[off:off + sc_mod.FRAME_HEAD])
        out.append(chan.open_frame(data[off:off + size]))
        off += size
    return out


def wire_vectors_selftest() -> None:
    try:
        link_v3.vectors_selftest(COMPANION_SK, fake_companion.companion_pin(COMPANION_SK))
    except link_v3.LinkSetupError as e:
        raise PeerFailure(f"selftest — {e}") from None
    except sc_mod.LinkViolation as e:
        raise PeerFailure(f"selftest — the vector handshake was refused ({e})") from None


def selftest() -> int:
    """Every `Link` code path the phases use, against AzOSRobotBrain's
    initiator side (the kernel's role), in memory. A broken import, a moved
    attribute or a framing change fails here instead of as a QEMU boot that
    reads like a kernel fault."""
    fake_companion.selftest_framing()
    where = os.path.realpath(os.path.dirname(os.path.abspath(sc_mod.__file__)))
    if where != COMPANION_DIR:
        raise PeerFailure(f"selftest — secure_channel imported from {where}, not {COMPANION_DIR}")
    wire_vectors_selftest()
    robot_sk = os.urandom(sc_mod.DH_LEN)
    robot_pin = sc_mod.public_key(robot_sk)
    companion_pin = sc_mod.public_key(COMPANION_SK)
    kernel = IkChannel(robot_sk, companion_pin, is_initiator=True)
    wire = _Wire()
    link = Link(wire, COMPANION_SK, robot_pin)
    # The kernel speaks first: its frame carries no pattern byte.
    reply = link.sc.handle_handshake(kernel.start_handshake())
    assert kernel.handle_handshake(reply) is None
    assert link.sc.is_established and kernel.is_established
    assert link.sc.remote_static == robot_pin
    # A robot that is not the pinned one is refused before any reply.
    stranger = IkChannel(os.urandom(sc_mod.DH_LEN), companion_pin, is_initiator=True)
    other = Link(wire, COMPANION_SK, robot_pin)
    try:
        other.sc.handle_handshake(stranger.start_handshake())
        raise PeerFailure("selftest — a robot with another static key was accepted")
    except sc_mod.LinkViolation:
        pass
    assert not other.sc.is_established
    assert link.sc.session_id == kernel.session_id and len(link.sc.session_id) == 16

    def kernel_sends(ptype: int, payload: bytes, rekey: bool = False) -> bytes:
        if rekey:
            kernel.request_rekey()
        return kernel.seal_message(companion_protocol.build_packet(ptype, payload))

    sensor = companion_protocol.SensorPacket(1, 7400, (0, 0, 1000), (0, 0, 0), 0, 0, 0, 0, 0, 0)
    # A kernel REKEY, then a SensorPacket, fed one byte at a time.
    for b in kernel_sends(companion_protocol.SENSOR_PACKET, sensor.to_bytes(), rekey=True):
        link.feed(bytes([b]))
    assert (link.kernel_rekeys, link.sensors, link.since_kernel_rekey) == (1, 1, 1), vars(link)
    # A camera-sized message: one frame.
    link.feed(kernel_sends(companion_protocol.CAMERA_FRAME, bytes(5000)))
    assert link.types.get(companion_protocol.CAMERA_FRAME) == 1 and link.dropped == 0
    assert non_camera_types(link) == [companion_protocol.SENSOR_PACKET], link.types

    # Companion REKEY + PKT_ESTOP, as phase 3 seals it.
    link.send(fake_companion.PKT_ESTOP, bytes([0]), rekey=True)
    opened = _open_all(kernel, wire.sent[-1])
    assert [k for k, _ in opened] == [SC.RECORD_REKEY, SC.RECORD_DATA], opened
    parsed = companion_protocol.parse_packet(opened[1][1])
    assert parsed == (fake_companion.PKT_ESTOP, bytes([0])), parsed
    link.feed(kernel_sends(companion_protocol.SENSOR_PACKET, sensor.to_bytes()))
    assert link.since_companion_rekey == 1

    # Phase 5: the tampered frame is refused and ends the session.
    link.send(fake_companion.PKT_ACTUATOR, DRIVE, tamper=True)
    try:
        _open_all(kernel, wire.sent[-1])
        raise PeerFailure("selftest — the tampered frame opened")
    except sc_mod.LinkViolation:
        pass
    assert not kernel.is_established
    say(f"selftest ok — AzOSRobotBrain secure_channel from {where}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=9000,
                    help="0: any free port; the bound one is printed on the 'listening on' line")
    ap.add_argument("--image", help="disk image the kernel boots; ROBOT.PIN is read from it")
    ap.add_argument("--wait", type=float, default=180.0,
                    help="seconds to wait for the kernel's first connection")
    ap.add_argument("--gap", type=float, default=0.25, help="seconds between drive frames")
    ap.add_argument("--drive-s", type=float, default=12.0, help="phase 2 length")
    ap.add_argument("--after-s", type=float, default=20.0, help="phase 3 driving after the e-stop")
    ap.add_argument("--phase-timeout", type=float, default=30.0,
                    help="ceiling for each wait on the kernel inside a phase")
    ap.add_argument("--reconnect-wait", type=float, default=60.0,
                    help="seconds to wait for the kernel to dial again after the close")
    ap.add_argument("--noise-sk", default="",
                    help="hex of the companion's static private key, whose public half the kernel's "
                         "signed topology pins ([peer.companion] noise_pk); empty: the gate fixture key")
    ap.add_argument("--print-pin", action="store_true",
                    help="print the public half of the companion's static key (what the topology pins) and exit")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    try:
        if args.print_pin:
            print(fake_companion.companion_pin(bytes.fromhex(args.noise_sk) if args.noise_sk else COMPANION_SK).hex())
            return 0
        if args.selftest:
            return selftest()
        if not args.image:
            ap.error("--image is required")
        run(args)
        return 0
    except PeerFailure as e:
        say(f"FAIL {e}")
        return 1
    except AssertionError as e:
        say(f"FAIL selftest assertion: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
