# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The companion side of link v3 that every host peer shares.

`tools/gate/link_peer.py` and `tools/gate/fake_companion.py` both play the Noise
responder of the robot's `Noise_IK` link. This module is the one place that holds it:
AzOSRobotBrain's transport and Noise state with only the v3 prologue and no pattern
byte (`IkChannel`), the blocking responder handshake, the robot pin read out of an
image or a file, and the check of that handshake against the Rust vectors
(`tests/host/aead-link-tests/vectors.json`).

Importing it needs the optional companion repo (found by tools/lib/azos_tools.py); without
it the importer exits 4.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

COMPANION_DIR = azos_tools.companion_dir()
if COMPANION_DIR is None:
    print("[link-v3] FAIL import — no AzOSRobotBrain (set AZOS_COMPANION_DIR)", flush=True)
    sys.exit(4)
if COMPANION_DIR not in sys.path:
    sys.path.insert(1, COMPANION_DIR)
try:
    import secure_channel as sc_mod  # noqa: E402
except ImportError as e:
    print(f"[link-v3] FAIL import — AzOSRobotBrain is not importable from {COMPANION_DIR}: {e}", flush=True)
    sys.exit(4)

SC = sc_mod.SecureChannel
PROLOGUE = b"azos-companion-link-v3" + bytes([sc_mod.PATTERN_IK])
VECTORS = os.path.join(azos_tools.ROOT, "tests/host/aead-link-tests/vectors.json")


class LinkSetupError(Exception):
    """A pin or a vector the peer cannot start from."""


class HandshakeFailure(Exception):
    """The kernel's handshake did not complete; the message names why."""


class IkChannel(SC):
    """Link v3 on AzOSRobotBrain's transport and Noise state: only Noise_IK, the v3
    prologue, and no pattern byte before the first frame. The responder accepts
    only `peer_static`, the robot pin; the initiator (the kernel's role, for the
    selftests) goes toward `peer_static`, the companion pin."""

    def __init__(self, static_key: bytes, peer_static: bytes, *, is_initiator: bool = False,
                 eph: "bytes | None" = None) -> None:
        super().__init__(bytes(sc_mod.PSK_BYTES), is_initiator=False, _testing_eph_priv=eph)
        self._is_initiator = is_initiator
        self._pattern = sc_mod.PATTERN_IK
        self._expect_remote = None if is_initiator else peer_static
        self._hs = sc_mod.HandshakeState(sc_mod.PATTERN_IK, is_initiator, static_key,
                                         peer_static if is_initiator else None, PROLOGUE)

    def start_handshake(self) -> bytes:
        self._sent_pattern = True
        return self._write_frame()


def parse_pin(text: str, where: str) -> bytes:
    try:
        pin = bytes.fromhex(text.strip())
    except ValueError as e:
        raise LinkSetupError(f"{where} is not hex: {e}") from None
    if len(pin) != sc_mod.DH_LEN:
        raise LinkSetupError(f"{where} is {len(pin)} bytes, want {sc_mod.DH_LEN}")
    return pin


def robot_pin_from_file(path: str) -> bytes:
    """The robot's static public key as `tools/sign/companion_pin_provision.py --robot-pin-out` wrote it."""
    try:
        with open(path, encoding="ascii") as f:
            text = f.read()
    except (OSError, UnicodeDecodeError) as e:
        raise LinkSetupError(f"cannot read the robot pin {path}: {e}") from None
    return parse_pin(text, f"the robot pin {path}")


def robot_pin_from_image(image: str) -> bytes:
    """The robot's static public key, as the image's provisioning wrote it to ::ROBOT.PIN."""
    try:
        out = subprocess.run(["mcopy", "-n", "-i", image, "::ROBOT.PIN", "-"],
                             check=True, capture_output=True, timeout=30).stdout
        text = out.decode("ascii")
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError) as e:
        raise LinkSetupError(f"cannot read ::ROBOT.PIN from {image}: {e}") from None
    return parse_pin(text, f"::ROBOT.PIN in {image}")


def _recv_exact(conn, n: int) -> bytes:
    out = bytearray()
    while len(out) < n:
        try:
            chunk = conn.recv(n - len(out))
        except OSError as e:
            raise HandshakeFailure(f"receive failed: {e}") from None
        if not chunk:
            raise HandshakeFailure("kernel closed the connection")
        out += chunk
    return bytes(out)


def responder_handshake(conn, chan: IkChannel) -> None:
    """Run the companion-side handshake on a blocking `conn` until `chan` is established.
    The kernel dials and speaks first; any refusal ends it."""
    while not chan.is_established:
        head = _recv_exact(conn, sc_mod.FRAME_HEAD)
        try:
            total = sc_mod.handshake_frame_size(head)
        except ValueError as e:
            raise HandshakeFailure(f"kernel frame refused ({e})") from None
        body = _recv_exact(conn, total - sc_mod.FRAME_HEAD)
        try:
            reply = chan.handle_handshake(head + body)
        except sc_mod.LinkViolation as e:
            raise HandshakeFailure(f"kernel handshake refused ({e})") from None
        if reply:
            try:
                conn.sendall(reply)
            except OSError as e:
                raise HandshakeFailure(f"send failed: {e}") from None


def vectors_selftest(companion_sk: bytes, companion_pin: bytes) -> None:
    """The v3 handshake against the Rust vectors: the initiator's first message, the
    responder's reply and the session id, byte for byte."""
    import companion_pin_provision  # noqa: E402  (tools/sign, on sys.path through azos_tools)

    with open(VECTORS, encoding="utf-8") as f:
        v = json.load(f)
    if bytes.fromhex(v["companion_static_private"]) != companion_sk:
        raise LinkSetupError("the fixture companion key is not the vectors'")
    seed = bytes.fromhex(v["board_seed"])
    robot_sk = companion_pin_provision.derive(seed, companion_pin_provision.ROBOT_STATIC_LABEL)
    if companion_pin.hex() != v["companion_pin"] or sc_mod.public_key(companion_sk) != companion_pin \
            or sc_mod.public_key(robot_sk).hex() != v["robot_pin"]:
        raise LinkSetupError("the derived pins are not the vectors'")
    robot = IkChannel(robot_sk, companion_pin, is_initiator=True, eph=bytes.fromhex(v["robot_ephemeral_private"]))
    companion = IkChannel(companion_sk, sc_mod.public_key(robot_sk),
                          eph=bytes.fromhex(v["companion_ephemeral_private"]))
    msg1 = robot.start_handshake()
    if msg1.hex() != v["msg1"]:
        raise LinkSetupError("the robot's first message is not the Rust vector")
    msg2 = companion.handle_handshake(msg1)
    if msg2 is None or msg2.hex() != v["msg2"]:
        raise LinkSetupError("the companion's reply is not the Rust vector")
    robot.handle_handshake(msg2)
    if not (robot.is_established and companion.is_established):
        raise LinkSetupError("the vector handshake did not establish")
    if robot.session_id.hex() != v["session_id"] or companion.session_id != robot.session_id:
        raise LinkSetupError("the session id is not the Rust vector")
