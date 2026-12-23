#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""A companion that lies, for the `companion lies` QEMU scenarios.

Listens where the kernel dials (`behavior_server_ip:behavior_server_port` from
CONFIG.INI, which the standard disk image sets to 10.0.2.2:9000 — QEMU's SLIRP
maps 10.0.2.2 to the host, so this process is the peer) and sends frames that
are **structurally valid and semantically wrong**.

Why that shape and not a corrupt one: a bit-garbled frame is dropped by
`parse_packet`'s CRC check before it ever reaches the dispatch, which tests the
parser rather than the safety layer. What has never been exercised is a frame
that passes every structural check and carries content the kernel must refuse.
That is the "companion lies" failure mode the product thesis names, and the design
review records that nothing sends one:

    "No QEMU scenario sends a PKT_SEMANTIC_LEVEL to a booted kernel. The
     fail-closed unwrap_or(CONTAINED) on a truncated packet is the single most
     safety-relevant line in the design and has no runtime coverage at all."

This is the sender for that.

Not a stand-in for the companion repo. It speaks the wire format and nothing
else — no perception, no planning — because the point is to be a peer the
kernel cannot distinguish from a real one at the frame level. That includes the
link: the kernel's companion link is always a Noise_IK session, so every mode below
(except `--reconnect`, which resets connections) first runs the companion side of
the handshake, with AzOSRobotBrain's `secure_channel.py` through `link_v3.py`, toward
the robot whose pin the image carries (`--robot-pin FILE` or `--image IMG`), and then
sends each frame as one sealed message. The kernel dials this peer only when its signed
topology pins the companion's key (`--print-pin`).
"""

import argparse
import os
import socket
import struct
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "."))

MAGIC = b"CL"

# From crates/domains/robot/behavior/src/companion_protocol.rs. Restated rather than generated
# because this file must be able to send a type the kernel does NOT know, which
# a generated mirror could not express.
PKT_SEMANTIC_LEVEL = 0x8B
PKT_DEGRADE = 0x8A
PKT_ESTOP = 0x88
PKT_LINK_STATE = 0x8C  # the engine's report to the kernel; never valid from a companion
PKT_UNKNOWN_PROBE = 0x7F  # deliberately not a type the kernel handles
# The one frame this file SENDS BACK rather than at: ring 3's `companion_client`
# turns it into motor commands, and so does the kernel's own companion link.
PKT_ACTUATOR = 0x80

# `PKT_MODE` / `MODE_ID_ESTOP_RESET`: the only rearm path in the tree (see
# `crates/domains/robot/behavior/src/companion_protocol.rs`). Added, alongside the
# rule that this frame — sent BARE, exactly as below — is now a
# REQUEST the kernel records but never acts on by itself. See
# `kernel_estop_release` for the frame that DOES clear the latch: the same
# `mode_id`, with an operator-signed proof appended.
PKT_MODE = 0x81
MODE_ID_ESTOP_RESET = 0xFF

# `estop::RELEASE_CONTEXT` and the purposes in `crates/core/actuation/src/estop.rs`
# — restated rather than imported for the same reason as the packet types
# above: this file has to be able to send bytes the kernel's Rust never
# constructs for it (a FORGED proof, for the negative scenario), which a
# generated mirror could not express. The signed message is
# `RELEASE_CONTEXT || purpose || device id (16) || kind || subject (2, BE) ||
# nonce (8, BE)`: what is released (the e-stop latch, or one held device) and
# on which robot (the id of its device record), so a warrant replays neither
# on another robot under a shared key nor for another purpose.
RELEASE_CONTEXT = b"AZOS-RELEASE-v3"
RELEASE_PURPOSE_LATCH = 1
RELEASE_PURPOSE_HOLD = 2
DEVICE_ID_BYTES = 16

DEGRADE_LEVEL_CONTAINED = 3
DEGRADE_CLEAR = 0
DEGRADE_REASON_PROBE = 1

# ActuatorCmd payload, transcribed from `apply_actuator_cmd` in
# `userspace/services/companion_client/src/main.rs`:
#
#   [0] act_type    -- READ AND IGNORED by the client (`let _act_type`)
#   [1] n_channels  -- must be >= 2 or the client applies NOTHING, silently
#   [2] flags       -- bit 0 = emergency: motor_stop() and return
#   [3..] channels  -- i16 LITTLE-endian each; ch0 = left, ch1 = right
#
# Minimum 7 payload bytes. A frame that misses any of those conditions is
# dropped without a word, which is precisely how a serving peer produces a
# green scenario that proves nothing.
ACT_FLAG_EMERGENCY = 0x01

# The link: the kernel's companion link is Noise_IK (v3). The Noise state is
# AzOSRobotBrain's `secure_channel.py`, played here through `tools/gate/link_v3.py`
# (also `tools/gate/link_peer.py`'s), so nothing here restates it. Imported only when
# a mode needs a session: `--selftest-framing`, `--print-pin` and `--reconnect` stay
# free of the sibling repo.
#
# The companion's static key is the one the kernel's signed topology pins in its
# `[peer.companion]` row (`--print-pin` gives the public half); the robot's is the
# one its board seed derives, whose public half the image carries in ::ROBOT.PIN.
# Default static key of the companion: a throwaway gate fixture, the key of the host KATs.
COMPANION_SK = bytes([0x77]) * 32


def companion_pin(sk: bytes = COMPANION_SK) -> bytes:
    """The public half of the companion's static key: what the topology pins."""
    try:
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    except ImportError:
        raise SystemExit("error: the companion pin needs the 'cryptography' package") from None
    return X25519PrivateKey.from_private_bytes(sk).public_key().public_bytes_raw()


def load_link():
    """`tools/gate/link_v3.py`; exits 4 without the companion repo."""
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
    import azos_tools  # noqa: F401
    import link_v3
    return link_v3


class LinkIdentity:
    """What the companion's side of one session is made of: its own static key and the
    robot pin it accepts (any other robot is refused before a reply)."""

    def __init__(self, static_key: bytes, robot_pin: bytes) -> None:
        self.static_key = static_key
        self.robot_pin = robot_pin


def load_identity(robot_pin: str = None, image: str = None, noise_sk: str = "") -> LinkIdentity:
    """The robot pin of `--robot-pin FILE` or of `::ROBOT.PIN` in `--image IMG` (mtools),
    with the companion key of `--noise-sk` (hex) or the fixture."""
    if not robot_pin and not image:
        raise SystemExit("error: this mode speaks to the kernel's companion link, which is "
                         "always a Noise_IK session: give --robot-pin FILE or --image IMG")
    link = load_link()
    try:
        pin = link.robot_pin_from_file(robot_pin) if robot_pin else link.robot_pin_from_image(image)
    except link.LinkSetupError as e:
        raise SystemExit(f"error: {e}") from None
    return LinkIdentity(bytes.fromhex(noise_sk) if noise_sk else COMPANION_SK, pin)


class EncPeer:
    """One accepted connection of `--serve`: the companion-side (Noise responder)
    handshake, then sealed frames both ways. The client dials and speaks first.

    The dialer is the robot's behaviour engine (`companion_client`, ring 3), the
    image's one companion link.

    States: `hs` (mid-handshake), `est` (session established), `dead`. `role` is
    None until the first message.
    """

    def __init__(self, link, ident: LinkIdentity):
        self.link = link
        self.sc_mod = link.sc_mod
        self.sc = link.IkChannel(ident.static_key, ident.robot_pin)
        self.state = "hs"
        self.buf = bytearray()
        self.role = None
        self.sensors = 0
        self.client_rekeys = 0
        # A client REKEY whose completion (a frame opened under the new key)
        # has not been seen yet: its number, 0 when none.
        self.rekey_pending = 0

    def feed(self, data: bytes):
        """Consume inbound bytes. Returns the handshake frames to send back
        (None when there is nothing to answer yet). Raises on a refused
        session."""
        self.buf += data
        m = self.sc_mod
        out = b""
        while self.state == "hs" and len(self.buf) >= m.FRAME_HEAD:
            total = m.handshake_frame_size(bytes(self.buf[:m.FRAME_HEAD]))
            if len(self.buf) < total:
                break
            frame = bytes(self.buf[:total])
            del self.buf[:total]
            reply = self.sc.handle_handshake(frame)
            if reply:
                out += reply
            if self.sc.is_established:
                self.state = "est"
        if self.state == "est":
            self._records()
        return out or None

    def _records(self) -> None:
        m = self.sc_mod
        hs = m.FRAME_HEAD
        while len(self.buf) >= hs:
            size = self.sc.frame_size(bytes(self.buf[:hs]))
            if len(self.buf) < size:
                return
            frame = bytes(self.buf[:size])
            del self.buf[:size]
            kind, payload = self.sc.open_frame(frame)
            if kind == self.sc_mod.SecureChannel.RECORD_REKEY:
                self.client_rekeys += 1
                self.rekey_pending = self.client_rekeys
                print(f"[fake-companion] client REKEY #{self.client_rekeys} opened", flush=True)
                continue
            ptype = payload[2] if len(payload) > 2 else None
            if self.role is None:
                self.role = "client"
                print(f"[fake-companion] session is the client's "
                      f"(first message type 0x{ptype or 0:02x})", flush=True)
            if ptype == 0x01:
                self.sensors += 1
                if self.sensors == 1:
                    print("[fake-companion] opened a sealed SensorPacket from the client "
                          "(first of this session)", flush=True)
                # The rekey frame only announces the ratchet; the rekey is
                # COMPLETE once a message sealed under the new key opens.
                # Printed only here.
                if self.rekey_pending:
                    print(f"[fake-companion] client REKEY #{self.rekey_pending} completed: "
                          "a SensorPacket opened under the new key", flush=True)
                    self.rekey_pending = 0

    def seal(self, frame: bytes, *, rekey: bool = False) -> bytes:
        if rekey:
            self.sc.request_rekey()
        return self.sc.seal_message(frame)


class SealedConn:
    """A blocking socket carrying the companion side of one Noise session: what
    the kernel-link modes (`kernel_estop`, the lying script) send with
    `sendall` is sealed first, one frame per message. Receives are drained
    unopened: this side never needs the kernel's frames, and its own send
    direction does not depend on them."""

    def __init__(self, sock, sc) -> None:
        self._sock = sock
        self._sc = sc

    @classmethod
    def accept(cls, sock, ident: LinkIdentity, timeout: float = 15.0):
        """Run the responder handshake on `sock`; `None` (with the reason
        printed) when the robot's handshake does not complete."""
        link = load_link()
        sc = link.IkChannel(ident.static_key, ident.robot_pin)
        sock.settimeout(timeout)
        try:
            link.responder_handshake(sock, sc)
        except link.HandshakeFailure as e:
            print(f"[fake-companion] FAIL handshake — {e}", flush=True)
            return None
        print(f"[fake-companion] session established sid={sc.session_id.hex()}", flush=True)
        return cls(sock, sc)

    def sendall(self, frame: bytes) -> None:
        self._sock.sendall(self._sc.seal_message(frame))

    def __getattr__(self, name):
        return getattr(self._sock, name)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self._sock.close()


def crc8(data: bytes) -> int:
    """CRC-8/MAXIM, polynomial 0x31 — transcribed from `companion_protocol.rs`.

    Transcribed rather than imported: the kernel's copy is Rust in a `no_std`
    crate, and a Python reimplementation that disagreed would make every frame
    below get dropped by the CRC check instead of reaching the dispatch — which
    would look exactly like the kernel ignoring them. The `--selftest` flag
    exists to make that failure loud instead of silent.
    """
    crc = 0x00
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = ((crc << 1) ^ 0x31) & 0xFF if crc & 0x80 else (crc << 1) & 0xFF
    return crc


def build_packet(pkt_type: int, payload: bytes) -> bytes:
    """`MAGIC | type | len u16 LE | payload | crc8(header+payload)`."""
    header = MAGIC + bytes([pkt_type, len(payload) & 0xFF, (len(payload) >> 8) & 0xFF])
    body = header + payload
    return body + bytes([crc8(body)])


def actuator_payload(left: int, right: int, flags: int = 0,
                     act_type: int = 0, n_channels: int = 2) -> bytes:
    """Build an ActuatorCmd payload. `left`/`right` are signed i16."""
    return bytes([act_type, n_channels & 0xFF, flags]) + struct.pack("<hh", left, right)


def announce_port(host: str, srv) -> int:
    """Print the port actually bound and return it. `--port 0` asks the OS for
    a free one; the gate row reads it back from this line and points the
    image's CONFIG.INI at it (ci_check.sh `run_companion_peer_boot`), so no other
    guest on the host -- they all dial 9000 -- can reach this peer."""
    port = srv.getsockname()[1]
    print(f"[fake-companion] listening on {host}:{port}", flush=True)
    return port


def kernel_estop(host: str, port: int, duration: float, gap: float,
                 ident: LinkIdentity, send_estop: bool = True) -> int:
    """Drive the KERNEL's own companion link, then `PKT_ESTOP`, then keep driving.

    A different target from `--serve`. That mode answers ring 3's
    `companion_client`; this one talks to the kernel's `behavior_task` companion link,
    which is the only thing that handles `PKT_ESTOP` over TCP. The two do not
    run in the same image: this mode's image has the link key and the
    REFLEX autorun, the ring-3 client's has COMPCLI.

    **The script is drive / stop / DRIVE AGAIN, and the third phase is the
    assertion.** `PKT_ESTOP` latches, so what follows it is the only way to see
    the latch from outside: every command after it must reach the wheels as
    duty 0. Asserting on the `[COMPANION] ESTOP received` console line instead
    would be a false green — measured on the ring-3 path, where a handler that
    skipped the latch still printed "envelope latched" and the robot drove 20
    more times.

    Pushes on a timer rather than answering inbound traffic: the kernel link's
    own send cadence is not this test's business, and a peer that only replies
    would sit silent if the kernel went quiet for its own reasons.
    """
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(1)
    port = announce_port(host, srv)
    srv.settimeout(duration)
    print(f"[fake-companion] kernel-estop mode on {host}:{port}", flush=True)
    try:
        conn, addr = srv.accept()
    except socket.timeout:
        print("[fake-companion] FAIL no-robot — nothing connected", flush=True)
        return 2
    print(f"[fake-companion] robot connected from {addr[0]}", flush=True)
    conn = SealedConn.accept(conn, ident)
    if conn is None:
        return 4

    drive = build_packet(PKT_ACTUATOR, actuator_payload(60, 60))
    # One reason byte, matching `EStopCmd` in ../AzOSRobotBrain/protocol.py:
    # 0 = ESTOP_REASON_OPERATOR.
    estop = build_packet(PKT_ESTOP, bytes([0]))

    def drain(c):
        # Never stop reading. A peer that holds a connection open without
        # draining creates TCP backpressure that looks exactly like a kernel
        # transport bug -- it was reported as one once.
        try:
            c.setblocking(False)
            while c.recv(4096):
                pass
        except (BlockingIOError, OSError):
            pass
        finally:
            try:
                c.setblocking(True)
            except OSError:
                pass

    sent = 0
    with conn:
        conn.settimeout(5.0)
        try:
            # Phase 1 — get the wheels moving.
            for _ in range(int(max(1.0, duration * 0.3) / gap)):
                conn.sendall(drive); sent += 1; drain(conn); time.sleep(gap)
            print(f"[fake-companion] phase 1 done: {sent} drive frames", flush=True)

            # Phase 2 — the e-stop, unless the stop is coming from somewhere
            # else. `--kernel-drive` is this same script with the frame
            # withheld: the GPIO kill-switch scenario needs a peer that only
            # ever asks the robot to move, so that anything which stops it can
            # only have been the switch.
            if send_estop:
                conn.sendall(estop)
                print("[fake-companion] sent PKT_ESTOP", flush=True)
            else:
                print("[fake-companion] withholding PKT_ESTOP (drive-only)", flush=True)
            time.sleep(gap)
            drain(conn)

            # Phase 3 — keep asking. THIS is what the scenario asserts on.
            after = 0
            for _ in range(int(max(1.0, duration * 0.5) / gap)):
                conn.sendall(drive); after += 1; drain(conn); time.sleep(gap)
            print(f"[fake-companion] phase 3 done: {after} drive frames "
                  f"after the e-stop", flush=True)
        except OSError as e:
            print(f"[fake-companion] link error {e}", flush=True)
            return 3
    print(f"[fake-companion] PASS kernel-estop script complete", flush=True)
    return 0


def mode_request_payload(mode_id: int = MODE_ID_ESTOP_RESET) -> bytes:
    """The historical, unchanged 1-byte `PKT_MODE` payload — a bare REQUEST
    (or, for any other `mode_id`, an ordinary mode change). Never clears the
    latch on its own."""
    return bytes([mode_id])


def release_message(device_id: bytes, nonce: int, purpose: int = RELEASE_PURPOSE_LATCH,
                    kind: int = 0, subject: int = 0, arming: int = 0) -> bytes:
    """The bytes an operator signs: `estop::release_message`'s contract,
    restated from its `pub` constants (this process has no Rust to import
    from). The e-stop latch has kind and subject 0 and names the arming it
    releases (the number the kernel logs on a refused request); a hold names 0."""
    if len(device_id) != DEVICE_ID_BYTES:
        raise ValueError(f"device id must be {DEVICE_ID_BYTES} bytes, got {len(device_id)}")
    return (RELEASE_CONTEXT + bytes([purpose]) + device_id + bytes([kind])
            + subject.to_bytes(2, "big") + arming.to_bytes(8, "big") + nonce.to_bytes(8, "big"))


def load_device_id(image: str = None) -> bytes:
    """The id of `image`'s device record (`tools/sign/device_provision.py`), the
    robot a release warrant names; 16 zero bytes for no image or no record,
    which only a development kernel without a record accepts."""
    if image:
        sign = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../sign")
        if sign not in sys.path:
            sys.path.insert(0, sign)
        import device_provision
        rec = device_provision.read_record(image)
        if rec is not None:
            return rec[0]
    return bytes(DEVICE_ID_BYTES)


def mode_release_payload(priv_key_path, nonce: int, device_id: bytes,
                         mode_id: int = MODE_ID_ESTOP_RESET, arming: int = 1) -> bytes:
    """The LONGER `PKT_MODE` payload that carries an operator-signed release
    proof of the e-stop latch of the robot `device_id` names:
    `mode_id (1) || arming (8, big-endian) || nonce (8, big-endian) ||
    Ed25519 signature (64)`, matching `estop::LATCH_PROOF_BYTES`. The warrant
    releases the arming it names and no later one. The signature is over [`release_message`].
    """
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError:
        print("error: install the 'cryptography' package: pip install --require-hashes -r tools/build/requirements-build.txt",
              file=sys.stderr)
        raise
    priv_raw = open(priv_key_path, "rb").read()
    if len(priv_raw) != 32:
        raise ValueError(f"operator private key must be 32 bytes, got {len(priv_raw)}")
    priv = Ed25519PrivateKey.from_private_bytes(priv_raw)
    nonce_be = nonce.to_bytes(8, "big")
    sig = priv.sign(release_message(device_id, nonce, arming=arming))
    assert len(sig) == 64, sig
    return bytes([mode_id]) + arming.to_bytes(8, "big") + nonce_be + sig


RELAX_CONTEXT = b"AZOS-RELAX-v1"
RELAX_BODY_MAX = 8


def relax_message(device_id: bytes, kind: int, body: bytes, nonce: int) -> bytes:
    """The bytes an operator signs to relax frame `kind` with `body`:
    `estop::relax_message`'s contract, restated from its `pub` constants."""
    if len(device_id) != DEVICE_ID_BYTES or len(body) > RELAX_BODY_MAX:
        raise ValueError("bad device id or body length")
    return (RELAX_CONTEXT + device_id + bytes([kind, len(body)])
            + body.ljust(RELAX_BODY_MAX, b"\0") + nonce.to_bytes(8, "big"))


def signed_degrade_clear(priv_key_path, nonce: int, device_id: bytes) -> bytes:
    """The `PKT_DEGRADE` clear with the operator's warrant: `DEGRADE_CLEAR (1) ||
    nonce (8, big-endian) || Ed25519 signature (64)`, the signature over
    [`relax_message`]."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    priv_raw = open(priv_key_path, "rb").read()
    if len(priv_raw) != 32:
        raise ValueError(f"operator private key must be 32 bytes, got {len(priv_raw)}")
    body = bytes([DEGRADE_CLEAR])
    sig = Ed25519PrivateKey.from_private_bytes(priv_raw).sign(
        relax_message(device_id, PKT_DEGRADE, body, nonce))
    return build_packet(PKT_DEGRADE, body + nonce.to_bytes(8, "big") + sig)


def contained_clear(host: str, port: int, wait: float, gap: float,
                    operator_priv, ident: LinkIdentity, device_id: bytes) -> int:
    """Arm containment over the link, stay silent for a while, then send the
    operator's signed clear. The engine's session has to survive the
    containment for the clear to arrive: the robot's other writes are refused
    while it holds."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(1)
    port = announce_port(host, srv)
    srv.settimeout(wait)
    try:
        conn, addr = srv.accept()
    except socket.timeout:
        print("[fake-companion] FAIL no-robot — nothing connected", flush=True)
        return 2
    print(f"[fake-companion] robot connected from {addr[0]}", flush=True)
    conn = SealedConn.accept(conn, ident)
    if conn is None:
        return 4
    try:
        clear = signed_degrade_clear(operator_priv, 1, device_id)
    except (OSError, ValueError, ImportError) as e:
        print(f"[fake-companion] FAIL could not build the signed clear: {e}", flush=True)
        return 4
    with conn:
        conn.settimeout(5.0)
        try:
            conn.sendall(build_packet(PKT_DEGRADE, bytes([DEGRADE_REASON_PROBE])))
            print("[fake-companion] sent DEGRADE (arm containment)", flush=True)
            time.sleep(max(gap, 3.0))
            conn.sendall(clear)
            print("[fake-companion] sent signed DEGRADE clear", flush=True)
            time.sleep(max(gap, 3.0))
        except OSError as e:
            print(f"[fake-companion] link error {e}", flush=True)
            return 3
    print("[fake-companion] PASS contained-clear script complete", flush=True)
    return 0


def kernel_estop_release(host: str, port: int, duration: float, gap: float,
                         operator_priv, ident: LinkIdentity, device_id: bytes, arming: int = 1) -> int:
    """Drive / latch / REQUEST (must not clear) / RELEASE (must clear).

    Proves that rule end to end over the same TCP companion
    link `--kernel-estop` uses: `PKT_ESTOP` latches, a bare `PKT_MODE`
    `MODE_ID_ESTOP_RESET` (phase 3) is recorded but changes nothing — the
    wheels must stay at duty 0 through phase 4 — and only the operator-signed
    `PKT_MODE` (phase 5, longer payload, same `mode_id`) actually clears it,
    which phase 6 (driving again) must show.

    Four phases turned into six for the same reason `kernel_estop`'s docstring
    gives for its own three: the assertion is a BEFORE and an AFTER around
    each state change, on the kernel's own `[ACTSMOKE] kernel motor` writes,
    never on a console line that only says a handler ran.
    """
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(1)
    port = announce_port(host, srv)
    srv.settimeout(duration)
    print(f"[fake-companion] kernel-estop-release mode on {host}:{port}", flush=True)
    try:
        conn, addr = srv.accept()
    except socket.timeout:
        print("[fake-companion] FAIL no-robot — nothing connected", flush=True)
        return 2
    print(f"[fake-companion] robot connected from {addr[0]}", flush=True)
    conn = SealedConn.accept(conn, ident)
    if conn is None:
        return 4

    drive = build_packet(PKT_ACTUATOR, actuator_payload(60, 60))
    estop = build_packet(PKT_ESTOP, bytes([0]))
    request = build_packet(PKT_MODE, mode_request_payload())
    try:
        release = build_packet(PKT_MODE, mode_release_payload(operator_priv, 1, device_id, arming=arming))
    except (OSError, ValueError) as e:
        print(f"[fake-companion] FAIL could not build the release proof: {e}", flush=True)
        return 4

    def drain(c):
        try:
            c.setblocking(False)
            while c.recv(4096):
                pass
        except (BlockingIOError, OSError):
            pass
        finally:
            try:
                c.setblocking(True)
            except OSError:
                pass

    n_each = int(max(1.0, duration * 0.2) / gap)
    with conn:
        conn.settimeout(5.0)
        try:
            for _ in range(n_each):
                conn.sendall(drive); drain(conn); time.sleep(gap)
            print("[fake-companion] phase 1 done: driving", flush=True)

            conn.sendall(estop); drain(conn); time.sleep(gap)
            print("[fake-companion] sent PKT_ESTOP", flush=True)

            conn.sendall(request); drain(conn); time.sleep(gap)
            print("[fake-companion] sent bare ESTOP_RESET (request only)", flush=True)

            # THE FIRST ASSERTION WINDOW: must stay at duty 0.
            for _ in range(n_each):
                conn.sendall(drive); drain(conn); time.sleep(gap)
            print("[fake-companion] phase 3 done: request must not have cleared", flush=True)

            conn.sendall(release); drain(conn); time.sleep(gap)
            print("[fake-companion] sent signed ESTOP_RESET (operator release)", flush=True)

            # THE SECOND ASSERTION WINDOW: must drive again.
            for _ in range(n_each):
                conn.sendall(drive); drain(conn); time.sleep(gap)
            print("[fake-companion] phase 5 done: release must have cleared", flush=True)
        except OSError as e:
            print(f"[fake-companion] link error {e}", flush=True)
            return 3
    print("[fake-companion] PASS kernel-estop-release script complete", flush=True)
    return 0


def selftest_framing() -> int:
    """Prove the framing agrees with the kernel's before trusting a run.

    A wrong CRC produces a scenario that fails for the wrong reason: the kernel
    drops the frame at `parse_packet` and the log looks identical to a kernel
    that received nothing. These vectors are small enough to check by hand
    against `companion_protocol.rs`.
    """
    # An empty-payload SEMANTIC_LEVEL: the exact frame the fail-closed branch
    # is written for.
    # The e-stop frame the kernel-estop mode sends. One reason byte, so a
    # zero-length payload here would mean the mode was sending a frame this
    # check never looked at.
    e = build_packet(PKT_ESTOP, bytes([0]))
    assert e[:2] == MAGIC and e[2] == PKT_ESTOP, e
    assert e[3] == 1 and e[4] == 0, e
    assert e[5] == 0, e
    assert e[-1] == crc8(e[:-1]), e

    f = build_packet(PKT_SEMANTIC_LEVEL, b"")
    assert f[:2] == MAGIC, f
    assert f[2] == PKT_SEMANTIC_LEVEL
    assert f[3] == 0 and f[4] == 0, "length must be 0, little-endian"
    assert len(f) == 6, f"empty frame must be 6 bytes, got {len(f)}"
    assert f[5] == crc8(f[:5])
    # And a one-byte one, so the length field is exercised as non-zero.
    g = build_packet(PKT_SEMANTIC_LEVEL, bytes([200]))
    assert len(g) == 7 and g[3] == 1 and g[5] == 200
    assert g[6] == crc8(g[:6])
    # And the ActuatorCmd the --serve mode sends. Checked here for the same
    # reason as the frames above: a wrong CRC or a wrong field order is
    # dropped silently by the client, and the log then looks exactly like a
    # client that received nothing and did nothing.
    pay = actuator_payload(-2, 400)
    assert len(pay) == 7, f"minimum payload is 7 bytes, got {len(pay)}"
    assert pay[1] >= 2, "n_channels < 2 makes the client apply nothing"
    assert pay[2] == 0, "flags must be clear or the client emergency-stops"
    # i16 LITTLE-endian, and the sign must survive. -2 is 0xFFFE LE = FE FF.
    assert pay[3] == 0xFE and pay[4] == 0xFF, f"left channel wrong: {pay[3:5].hex()}"
    assert struct.unpack("<h", pay[3:5])[0] == -2
    assert struct.unpack("<h", pay[5:7])[0] == 400
    h = build_packet(PKT_ACTUATOR, pay)
    assert h[2] == PKT_ACTUATOR and h[3] == 7 and h[4] == 0
    assert h[-1] == crc8(h[:-1])

    # The bare ESTOP_RESET request: still exactly 1 byte, unchanged by the
    # latch rule — that is the whole point ("keep the wire format").
    req = mode_request_payload()
    assert req == bytes([0xFF]), req
    m = build_packet(PKT_MODE, req)
    assert m[2] == PKT_MODE and m[3] == 1 and m[4] == 0 and m[5] == 0xFF
    assert m[-1] == crc8(m[:-1])

    # The signed release: mode_id unchanged, 72 bytes longer. Signs with a
    # throwaway key (selftest only checks framing, not that any particular
    # kernel accepts it) and verifies the signature independently with the
    # SAME library that produced it, so a selftest that only checked its own
    # length would not catch a byte-order or concatenation-order mistake.
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey, Ed25519PublicKey)
        import tempfile, os as _os
        seed = bytes(range(32))
        with tempfile.NamedTemporaryFile(delete=False) as tf:
            tf.write(seed)
            priv_path = tf.name
        try:
            dev = bytes(range(0xA0, 0xB0))
            rel = mode_release_payload(priv_path, 0x1122334455667788, dev)
        finally:
            _os.unlink(priv_path)
        assert len(rel) == 1 + 8 + 8 + 64, f"release payload must be 81 bytes, got {len(rel)}"
        assert rel[0] == 0xFF, "mode_id must be unchanged inside the longer payload"
        assert rel[1:9] == (1).to_bytes(8, "big"), "the arming comes first, big-endian"
        assert rel[9:17] == (0x1122334455667788).to_bytes(8, "big"), "nonce must be big-endian"
        pub = Ed25519PrivateKey.from_private_bytes(seed).public_key()
        msg = RELEASE_CONTEXT + bytes([RELEASE_PURPOSE_LATCH]) + dev + bytes(3) + rel[1:9] + rel[9:17]
        assert len(msg) == len(RELEASE_CONTEXT) + 1 + 16 + 3 + 8 + 8
        pub.verify(rel[17:], msg)  # raises if wrong
        # Another robot's id, or the hold-release purpose, is another message.
        for other in (release_message(bytes(16), 0x1122334455667788, arming=1),
                      release_message(dev, 0x1122334455667788, RELEASE_PURPOSE_HOLD, 1, 0),
                      release_message(dev, 0x1122334455667788, arming=2)):
            try:
                pub.verify(rel[17:], other)
            except Exception:
                continue
            raise AssertionError("a latch warrant verified as another robot's, another purpose's or another arming's")
        rm = build_packet(PKT_MODE, rel)
        assert rm[2] == PKT_MODE and rm[3] == 81 and rm[4] == 0
        assert rm[-1] == crc8(rm[:-1])
    except ImportError:
        print("[fake-companion] selftest: 'cryptography' not installed, skipping "
              "the release-proof framing check", file=sys.stderr)

    # The signed degrade clear: the kernel's `relax_message` layout, checked
    # with the library that signs it.
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        import tempfile, os as _os
        seed = bytes(range(32))
        with tempfile.NamedTemporaryFile(delete=False) as tf:
            tf.write(seed)
            priv_path = tf.name
        try:
            dev = bytes(range(0xA0, 0xB0))
            frame = signed_degrade_clear(priv_path, 7, dev)
        finally:
            _os.unlink(priv_path)
        assert frame[2] == PKT_DEGRADE and frame[3] == 1 + 8 + 64 and frame[4] == 0, frame[:5]
        body = frame[5:-1]
        assert body[0] == DEGRADE_CLEAR and body[1:9] == (7).to_bytes(8, "big")
        msg = relax_message(dev, PKT_DEGRADE, bytes([DEGRADE_CLEAR]), 7)
        assert len(msg) == len(RELAX_CONTEXT) + 16 + 2 + RELAX_BODY_MAX + 8
        Ed25519PrivateKey.from_private_bytes(seed).public_key().verify(body[9:], msg)
        try:
            Ed25519PrivateKey.from_private_bytes(seed).public_key().verify(
                body[9:], relax_message(dev, PKT_DEGRADE, bytes([DEGRADE_CLEAR]), 8))
        except Exception:
            pass
        else:
            raise AssertionError("a relax warrant verified for another nonce")
    except ImportError:
        pass

    print("[fake-companion] selftest ok — framing matches companion_protocol.rs", flush=True)
    return 0


def selftest_link() -> None:
    """The v3 handshake against the Rust vectors, then this peer's own session code
    (`EncPeer`, `SealedConn`, the robot pin loader) against an initiator in memory, the
    kernel's role. A prologue or pattern that drifts from the kernel's fails here, not
    as a QEMU boot that reads like a kernel fault."""
    import contextlib
    import io
    import tempfile
    import threading

    link = load_link()
    m = link.sc_mod
    pin = companion_pin()
    try:
        link.vectors_selftest(COMPANION_SK, pin)
    except (link.LinkSetupError, m.LinkViolation) as e:
        raise AssertionError(f"the v3 handshake is not the Rust vectors': {e}") from None

    robot_sk = os.urandom(m.DH_LEN)
    robot_pin = m.public_key(robot_sk)
    ident = LinkIdentity(COMPANION_SK, robot_pin)

    robot = link.IkChannel(robot_sk, pin, is_initiator=True)
    peer = EncPeer(link, ident)
    reply = peer.feed(robot.start_handshake())
    assert reply is not None and robot.handle_handshake(reply) is None, "no reply to the robot's first message"
    assert peer.state == "est" and robot.is_established and peer.sc.remote_static == robot_pin
    robot.request_rekey()
    with contextlib.redirect_stdout(io.StringIO()):
        peer.feed(robot.seal_message(build_packet(0x01, bytes(8))))
    assert (peer.sensors, peer.client_rekeys, peer.rekey_pending) == (1, 1, 0), vars(peer)
    assert peer.role == "client"
    drive = build_packet(PKT_ACTUATOR, actuator_payload(60, 60))
    kind, payload = robot.open_frame(peer.seal(drive))
    assert (kind, payload) == (m.SecureChannel.RECORD_DATA, drive)

    stranger = link.IkChannel(os.urandom(m.DH_LEN), pin, is_initiator=True)
    try:
        EncPeer(link, ident).feed(stranger.start_handshake())
    except m.LinkViolation:
        pass
    else:
        raise AssertionError("a robot with another static key was accepted")

    def dial(sock, chan):
        sock.sendall(chan.start_handshake())
        head = link._recv_exact(sock, m.FRAME_HEAD)
        chan.handle_handshake(head + link._recv_exact(sock, m.handshake_frame_size(head) - m.FRAME_HEAD))

    a, b = socket.socketpair()
    robot2 = link.IkChannel(robot_sk, pin, is_initiator=True)
    t = threading.Thread(target=dial, args=(b, robot2))
    t.start()
    conn = SealedConn.accept(a, ident, timeout=5.0)
    t.join()
    assert conn is not None and robot2.is_established, "SealedConn.accept did not complete the handshake"
    conn.sendall(drive)
    head = link._recv_exact(b, m.FRAME_HEAD)
    wire = head + link._recv_exact(b, robot2.frame_size(head) - m.FRAME_HEAD)
    assert robot2.open_frame(wire) == (m.SecureChannel.RECORD_DATA, drive)
    a.close()
    b.close()

    a, b = socket.socketpair()
    stranger = link.IkChannel(os.urandom(m.DH_LEN), pin, is_initiator=True)
    b.sendall(stranger.start_handshake())
    with contextlib.redirect_stdout(io.StringIO()):
        refused = SealedConn.accept(a, ident, timeout=5.0)
    assert refused is None, "SealedConn.accept took a robot that is not the pinned one"
    a.close()
    b.close()

    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "robot.pin")
        with open(path, "w", encoding="ascii") as f:
            f.write(robot_pin.hex() + "\n")
        loaded = load_identity(path)
        assert loaded.robot_pin == robot_pin and loaded.static_key == COMPANION_SK
        with open(path, "w", encoding="ascii") as f:
            f.write(robot_pin.hex()[:-2] + "\n")
        try:
            load_identity(path)
        except SystemExit:
            pass
        else:
            raise AssertionError("a short robot pin was accepted")


def selftest() -> int:
    """The framing, then the link v3 handshake and session code."""
    selftest_framing()
    selftest_link()
    print("[fake-companion] selftest ok — Noise_IK v3 matches the Rust vectors", flush=True)
    return 0


# Each entry: (label, frame, what the kernel is expected to do).
def script_lies() -> list:
    """The 'companion lies' sequence: valid frames, refusable content."""
    return [
        ("semantic-level truncated (no payload byte)",
         build_packet(PKT_SEMANTIC_LEVEL, b""),
         "clamp to CONTAINED and record SAFETY_SEMANTIC_MALFORMED"),
        ("semantic-level out of range (200)",
         build_packet(PKT_SEMANTIC_LEVEL, bytes([200])),
         "clamp to CONTAINED"),
        ("degrade with no reason byte",
         build_packet(PKT_DEGRADE, b""),
         "ARM containment — it used to clear it"),
        ("a link-state frame, a kind only the engine may send (malformed state)",
         build_packet(PKT_LINK_STATE, bytes([9])),
         "dropped by the engine: the kernel never sees it, so no containment arms from it"),
        ("a packet type this build does not act on",
         build_packet(PKT_UNKNOWN_PROBE, b"\x01\x02"),
         "record SAFETY_UNKNOWN_PKT instead of dropping in silence"),
    ]


def serve(host: str, port: int, duration: float, emergency: bool, ident: LinkIdentity) -> int:
    """Accept, DRAIN, and answer the ring-3 client with ActuatorCmd frames.

    **Why draining is not optional.** An earlier stand-in accepted, read with a
    1 s timeout and then stopped reading while holding the connection open. The
    peer's receive window filled, TCP applied backpressure, and ring 3's
    `companion_client` logged "Send failed, disconnecting" — which reads exactly
    like a kernel transport bug and was reported as one. A test peer that does
    not consume is a false-bug generator, and the symptom shows up on the side
    that works. So: non-blocking, every open connection drained every pass.

    **Why it tells the dialers apart by their first message.** Two dialers
    reach this port — the kernel's own companion link and ring 3's `companion_client`
    — and under QEMU's SLIRP the source port seen here is the translated one.
    Both run the same Noise_IK session, so the handshake does not
    tell them apart either; the first message does (`EncPeer`). The kernel's
    link is drained and never answered, so it cannot race the ring-3 rows'
    ordering assertions with the script. And what each drives is separated
    where it is unambiguous: `MotorServer::speed` is reachable only by `ecall`,
    so a marker inside it fires for ring 3 and never for the kernel's own
    path, which publishes through a channel.

    **Why the order of commands is fixed.** Forward first: a positive speed
    goes through the `motor.speed` op, and `apply_motor_cmd` sends
    reverse down the `motor.direction` op, the typed form of the
    retired `SYS_MOTOR_ENABLE`. Reverse second, because it is the branch a real regression already
    hit once — `-50` sign-extended and the robot drove full speed FORWARD on a
    back-up command.

    Emergency is off by default, and when it IS enabled a plain drive command
    follows it — deliberately, and that command is the whole assertion. The
    e-stop is designed to STICK, so what follows it is not noise to be avoided:
    it is the only way to observe the latch from outside. The script's last
    entry repeats for the rest of the run, so the peer keeps asking for 60%
    against a latched machine. `duty=0` on every one of those is the proof;
    `duty=60` would mean the emergency did not hold.
    """
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(8)
    port = announce_port(host, srv)
    srv.settimeout(0.2)

    script = [("forward", actuator_payload(60, 60)),
              ("reverse", actuator_payload(-40, -40))]
    if emergency:
        script.append(("emergency", actuator_payload(0, 0, ACT_FLAG_EMERGENCY)))
        # Repeats to the end of the run — see the docstring: this is the
        # assertion, not an afterthought.
        script.append(("post-estop drive", actuator_payload(60, 60)))

    print(f"[fake-companion] serving on {host}:{port} for {duration:.0f}s; "
          f"script = {[n for n, _ in script]}", flush=True)

    conns = {}          # sock -> [addr, step, bytes_in]
    enc = {}            # sock -> EncPeer
    link = load_link()
    retired = []        # EncPeers of closed connections, for the summary
    accepts = 0
    sent = 0
    companion_rekeys = 0
    t0 = time.time()
    while time.time() - t0 < duration:
        try:
            c, a = srv.accept()
            c.setblocking(False)
            conns[c] = [a, 0, 0]
            accepts += 1
            print(f"[fake-companion] accept #{accepts}", flush=True)
            # The client speaks first (on the encrypted link the TCP client is the Noise
            # initiator); this side only answers.
            enc[c] = EncPeer(link, ident)
        except socket.timeout:
            pass
        except OSError as e:
            print(f"[fake-companion] accept error {e}", flush=True)

        for c in list(conns):
            a, step, got = conns[c]
            try:
                d = c.recv(4096)
            except BlockingIOError:
                continue
            except OSError as e:
                print(f"[fake-companion] conn error {e}", flush=True)
                conns.pop(c, None)
                if c in enc:
                    retired.append(enc.pop(c))
                continue
            if not d:
                print(f"[fake-companion] a peer closed after {got} B", flush=True)
                conns.pop(c, None)
                if c in enc:
                    retired.append(enc.pop(c))
                continue
            got += len(d)
            ep = enc[c]
            was = ep.state
            try:
                reply = ep.feed(d)
            except Exception as e:  # noqa: BLE001 — any refusal ends it
                print(f"[fake-companion] encrypted session refused: {e}", flush=True)
                c.close()
                conns.pop(c, None)
                retired.append(enc.pop(c))
                continue
            if reply is not None:
                c.setblocking(True)
                c.sendall(reply)
                c.setblocking(False)
            if ep.state == "est" and was != "est":
                print(f"[fake-companion] encrypted session established "
                      f"sid={ep.sc.session_id.hex()}", flush=True)
            if ep.state != "est" or was != "est" or ep.role != "client":
                # Nothing to answer: the handshake is still running or just
                # finished, or no message has arrived yet.
                conns[c] = [a, step, got]
                continue
            # Answer once per inbound read, walking the script and then
            # repeating its last entry — the client applies a command per loop
            # iteration and holding it steady is what keeps the motors driven.
            name, payload = script[min(step, len(script) - 1)]
            frame = build_packet(PKT_ACTUATOR, payload)
            try:
                # Once per session, on the third command: a companion-side
                # REKEY, so the client's receive ratchet is exercised.
                rekey = step == 2
                wire = ep.seal(frame, rekey=rekey)
                c.setblocking(True)
                c.sendall(wire)
                c.setblocking(False)
                if rekey:
                    companion_rekeys += 1
                    print(f"[fake-companion] sent companion REKEY (tx generation "
                          f"{ep.sc.tx_generation})", flush=True)
                sent += 1
                if step < len(script):
                    print(f"[fake-companion] sent ActuatorCmd '{name}' (sealed)", flush=True)
            except OSError as e:
                print(f"[fake-companion] send error {e}", flush=True)
                conns.pop(c, None)
                continue
            conns[c] = [a, step + 1, got]

    peers = retired + list(enc.values())
    est = [p for p in peers if p.state in ("est", "dead") and p.sc.session_id]
    print(f"[fake-companion] encrypted sessions={len(est)} "
          f"sealed_sensor_packets_opened={sum(p.sensors for p in peers)} "
          f"client_rekeys={sum(p.client_rekeys for p in peers)} "
          f"companion_rekeys={companion_rekeys}", flush=True)

    if accepts == 0:
        # Never treat silence as success.
        print("[fake-companion] FAIL no-robot — nothing connected", flush=True)
        return 2
    print(f"[fake-companion] PASS accepts={accepts} actuator_frames_sent={sent}",
          flush=True)
    return 0


def reconnect(host: str, port: int, duration: float) -> int:
    """Accept, read one burst, and reset the connection — for the whole run.

    The ring-3 client must give its socket back every time a connection ends.
    A client that closes the file descriptor without releasing the socket, or
    releases nothing, keeps working for exactly `MAX_SOCKETS_PER_TASK` dials and
    then can no longer create one. The only way to see that from outside is to
    make it dial more often than that, so this peer ends every connection it
    accepts: it waits for the first bytes (the client's SensorPacket), then
    closes with SO_LINGER 0 so the client's next send fails at once rather than
    after a FIN it may not notice.

    Both dialers get the same treatment — the kernel's own companion link reaches
    this port too, and SLIRP hides which is which. The count that matters is
    therefore taken from the kernel log, not from `accepts` here.
    """
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(8)
    port = announce_port(host, srv)
    srv.settimeout(0.2)
    print(f"[fake-companion] resetting every connection on {host}:{port} "
          f"for {duration:.0f}s", flush=True)

    accepts = 0
    t0 = time.time()
    while time.time() - t0 < duration:
        try:
            c, _ = srv.accept()
        except socket.timeout:
            continue
        except OSError as e:
            print(f"[fake-companion] accept error {e}", flush=True)
            continue
        accepts += 1
        c.settimeout(1.5)
        # The encrypted client speaks first too, so "its first bytes" are its
        # handshake message: nothing to send before them in either mode.
        try:
            got = len(c.recv(4096))
        except OSError:
            got = 0
        # A client that already closed (or reset) the connection makes this
        # setsockopt fail with EINVAL on macOS: the reset is then moot, and
        # the peer must keep accepting. Unhandled, it killed the peer
        # mid-row (seen in `ring-3 reconnects`: red after 51
        # resets, every later dial refused).
        try:
            c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        except OSError:
            pass
        c.close()
        print(f"[fake-companion] reset #{accepts} after {got} B", flush=True)

    if accepts == 0:
        print("[fake-companion] FAIL no-robot — nothing connected", flush=True)
        return 2
    print(f"[fake-companion] reconnect done accepts={accepts}", flush=True)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--port", type=int, default=9000)
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--wait", type=float, default=120.0,
                    help="seconds to wait for the robot to dial in")
    ap.add_argument("--gap", type=float, default=0.5,
                    help="seconds between frames, so each lands in its own "
                         "behaviour tick (the loop runs at 10 Hz)")
    ap.add_argument("--selftest", action="store_true",
                    help="the framing, then the Noise_IK v3 handshake against the Rust "
                         "vectors and this peer's session code (needs AzOSRobotBrain)")
    ap.add_argument("--selftest-framing", action="store_true",
                    help="the framing alone, which needs no AzOSRobotBrain")
    ap.add_argument("--serve", action="store_true",
                    help="answer SensorPackets with ActuatorCmd frames instead "
                         "of sending the lying script")
    ap.add_argument("--duration", type=float, default=30.0,
                    help="--serve only: seconds to keep serving")
    ap.add_argument("--kernel-drive", action="store_true",
                    help="the kernel-estop script with the PKT_ESTOP withheld: "
                         "drive throughout, so whatever stops the robot was "
                         "not this peer")
    ap.add_argument("--kernel-estop", action="store_true",
                    help="drive the KERNEL companion link, send PKT_ESTOP, then "
                         "keep driving -- the third phase is the assertion")
    ap.add_argument("--arming", type=int, default=1,
                    help="--kernel-estop-release: the arming number the release "
                         "warrant names (the number the kernel logs on a refused "
                         "request; the first latch event of a boot is 1)")
    ap.add_argument("--kernel-estop-release", action="store_true",
                    help="drive / latch / bare ESTOP_RESET (must NOT clear) / "
                         "operator-signed ESTOP_RESET (must clear) -- the "
                         "end to end")
    ap.add_argument("--contained-clear", action="store_true",
                    help="arm containment over the link, then send the operator's "
                         "signed DEGRADE clear (needs --operator-priv)")
    ap.add_argument("--operator-priv", type=str, default=None,
                    help="--kernel-estop-release, --contained-clear and the lying "
                         "script's signed clear: path to the 32-byte "
                         "raw Ed25519 seed of the operator authority's "
                         "PRIVATE key (the matching public half is what the "
                         "kernel loads from /fat/OPERATOR.PUB)")
    ap.add_argument("--emergency", action="store_true",
                    help="--serve only: append an emergency-stop command. Off "
                         "by default because in the kernel it is designed to "
                         "STICK, so it poisons anything asserted after it")
    ap.add_argument("--robot-pin", type=str, default=None, metavar="FILE",
                    help="the robot's static public key as 64 hex digits at this path "
                         "(`tools/sign/companion_pin_provision.py --robot-pin-out`, for the "
                         "image the kernel boots): the Noise_IK session every mode but "
                         "--reconnect runs, companion side (AzOSRobotBrain's secure_channel), "
                         "accepts only that robot. --serve also sends one "
                         "companion-side REKEY per session")
    ap.add_argument("--image", type=str, default=None, metavar="IMG",
                    help="read the robot pin from ::ROBOT.PIN of this disk image "
                         "(mtools) instead of --robot-pin; --kernel-estop-release "
                         "also signs for the id of its device record")
    ap.add_argument("--noise-sk", default="",
                    help="hex of the companion's static private key, whose public half the "
                         "kernel's signed topology pins ([peer.companion] noise_pk); "
                         "empty: the gate fixture key")
    ap.add_argument("--print-pin", action="store_true",
                    help="print the public half of the companion's static key (what the "
                         "topology pins) and exit")
    ap.add_argument("--reconnect", action="store_true",
                    help="reset every connection after its first bytes, for "
                         "--duration seconds, so the client has to dial again")
    args = ap.parse_args()

    if args.print_pin:
        print(companion_pin(bytes.fromhex(args.noise_sk) if args.noise_sk else COMPANION_SK).hex())
        return 0
    if args.selftest_framing:
        return selftest_framing()
    if args.selftest:
        return selftest()
    if args.reconnect:
        return reconnect(args.host, args.port, args.duration)
    ident = load_identity(args.robot_pin, args.image, args.noise_sk)
    if args.serve:
        return serve(args.host, args.port, args.duration, args.emergency, ident)
    if args.kernel_estop:
        return kernel_estop(args.host, args.port, args.duration, args.gap, ident)
    if args.kernel_drive:
        return kernel_estop(args.host, args.port, args.duration, args.gap, ident,
                            send_estop=False)
    if args.contained_clear:
        if not args.operator_priv:
            print("error: --contained-clear requires --operator-priv PATH", file=sys.stderr)
            return 1
        return contained_clear(args.host, args.port, args.wait, args.gap,
                               args.operator_priv, ident, load_device_id(args.image))
    if args.kernel_estop_release:
        if not args.operator_priv:
            print("error: --kernel-estop-release requires --operator-priv PATH",
                  file=sys.stderr)
            return 1
        return kernel_estop_release(args.host, args.port, args.duration,
                                    args.gap, args.operator_priv, ident,
                                    load_device_id(args.image), args.arming)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.host, args.port))
    srv.listen(1)
    srv.settimeout(args.wait)
    print(f"[fake-companion] listening on {args.host}:{srv.getsockname()[1]}", flush=True)

    try:
        conn, addr = srv.accept()
    except socket.timeout:
        # Never treat silence as success: a robot that never dialled is a
        # failure of the scenario, not a pass with nothing to assert.
        print(f"[fake-companion] FAIL no-robot — nothing connected within "
              f"{args.wait:.0f}s", flush=True)
        return 2

    print(f"[fake-companion] robot connected from {addr[0]}", flush=True)
    conn = SealedConn.accept(conn, ident)
    if conn is None:
        return 4
    with conn:
        conn.settimeout(5.0)
        frames = script_lies()
        if args.operator_priv:
            frames.append(("the operator's signed degrade clear",
                           signed_degrade_clear(args.operator_priv, 1, load_device_id(args.image)),
                           "lift containment: the link is the one write a contained robot still makes"))
        for label, frame, expect in frames:
            conn.sendall(frame)
            print(f"[fake-companion] sent {label} "
                  f"({len(frame)} B) — expect: {expect}", flush=True)
            time.sleep(args.gap)
        # Hold the connection open briefly. Closing immediately would make the
        # kernel take its clean-disconnect path (`offline_activate`), which is a
        # DIFFERENT failure mode — scenario 1, not this one — and would muddle
        # which behaviour the log is showing.
        time.sleep(2.0)
    print(f"[fake-companion] PASS sent {len(frames)} frames", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
