#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""estop_inject.py — the operator's end of the e-stop ingress over raw Ethernet.

The gate row "aarch64: e-stop ingress over raw Ethernet" (tools/gate/ci_check.sh)
boots a robot kernel with Kconfig ESTOP_INGRESS and ESTOP_INGRESS_ETH (the
dead-man latches by default) whose virtio-net is a QEMU `-netdev dgram`
channel: every datagram on it is one Ethernet frame. This tool sits on the
other end, with the board seed the row wrote into the image, and plays the
station. Both sequences first wait for the robot's STATUS (EtherType 0x88B5,
kind 0x81) and check its tag under the stop key derived from the seed, as the
kernel does: root = HKDF(salt "azos board seed v1", seed, "keystore"),
key = HKDF(salt "AZOS-ESTOP-KEY-v1", root, device id) (the image's device
record, `--device-id`; the all-zero id of a development image without one).

`--sequence deadman` (one boot):
  1. a STOP with a bad tag: STATUS must stay unlatched;
  2. heartbeats echoing the current challenge: the dead-man arms;
  3. heartbeats echoing a stale challenge only: the dead-man must latch the
     unlatched robot (STATUS latched and fired).

`--sequence flood` (another boot):
  1. heartbeats echoing the current challenge: the dead-man arms and the
     station is the sender that last verified;
  2. a flood from another MAC address, far more frames per pass than the
     receive slots: STOP frames for another boot id, and STOP frames that pass
     every check before the tag and fail the tag. The station keeps its
     heartbeats and sends its STOP into the flood: STATUS must turn latched
     with the dead-man not fired;
  3. STOPs on the held latch: STATUS must show the arming moved on (a
     release for the previous arming is no longer valid).

`--sequence release` (another boot, with `--operator-priv`, the operator's
Ed25519 key whose public half the row wrote into the image), heartbeats on
the current challenge all along so the dead-man stays fed:
  1. a STOP latches the robot at arming A; the operator signs a warrant for A;
  2. another STOP moves the arming to B: the warrant for A, sent in a RELEASE
     frame under a valid tag, must leave the robot latched;
  3. a RELEASE for B whose signature is not the operator's: still latched;
  4. the operator's warrant for B: STATUS must turn unlatched;
  5. a STOP (arming C) and the warrant for B sent again: still latched;
  6. the operator's warrant for C: unlatched.
A robot whose operator key changes while it runs: `--wait-line FILE TEXT` starts
the sequence once the boot log FILE holds TEXT, `--refused-priv` signs the
forged warrant of step 3 with a key the robot no longer obeys, and
`--nonce-base` lifts every nonce above the floor an earlier boot left.
The warrant is `AZOS-RELEASE-v3 || 1 || device id || 0 || 0 0 || arming (8) ||
nonce (8)`, signed with the `cryptography` package (imported only for this
sequence).

Exit 0 and `estop-inject: PASS` only when every step saw what it waits for.
Frame layout: rfcs/design-estop-without-tcp.md section 3 (the RELEASE frame
and STATUS carry the arming at 64 bits); the kernel side is
crates/core/actuation/src/estop_ingress.rs. Standard library only, but for the
release sequence's signatures.
"""
import argparse
import hashlib
import hmac
import socket
import struct
import sys
import time

ETH_TYPE = 0x88B5
TAG_CONTEXT = b"AZOS-ESTOP-v1"
KEY_CONTEXT = b"AZOS-ESTOP-KEY-v1"
SEED_SALT = b"azos board seed v1"
STOP, HEARTBEAT, RELEASE, STATUS = 1, 2, 3, 0x81
STATUS_LEN = 56
RELEASE_CONTEXT = b"AZOS-RELEASE-v3"
LATCHED, DEADMAN_ARMED, DEADMAN_FIRED = 1, 2, 4
STATION_MAC = bytes.fromhex("020000000099")
FLOODER_MAC = bytes.fromhex("020000000066")


def hkdf(salt, ikm, info, n=32):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:n]


def tag(key, device, body):
    return hmac.new(key, TAG_CONTEXT + device + body, hashlib.sha256).digest()[:16]


class Station:
    def __init__(self, sock, qemu_addr, key, device):
        self.sock, self.qemu, self.key, self.device = sock, qemu_addr, key, device
        self.dev = hashlib.sha256(device).digest()[:4]
        self.seq = 0
        self.robot_mac = None
        self.status = None
        self.first_challenge = None
        self.bad_status = 0

    def frame(self, kind, ctx, reason=0, bad=False, boot=None, seq=None):
        if seq is None:
            self.seq += 1
            seq = self.seq
        boot = self.status["boot"] if boot is None else boot
        body = b"AE" + bytes([1, kind]) + self.dev + struct.pack(">IQI", boot, seq, ctx & 0xFFFFFFFF)
        body += bytes([reason]) + bytes(7)
        t = bytearray(tag(self.key, self.device, body))
        if bad:
            t[0] ^= 0x80
        return body + bytes(t)

    def release(self, arming, nonce, sig, past=0):
        """A RELEASE frame: the arming and the nonce at 64 bits, the held source
        the warrant releases past (0 none) and three zero bytes, the warrant, the tag."""
        self.seq += 1
        body = b"AE" + bytes([1, RELEASE]) + self.dev + struct.pack(">IQQQ", self.status["boot"], self.seq, arming, nonce)
        body += bytes([past, 0, 0, 0]) + sig
        return body + tag(self.key, self.device, body)

    def send(self, payload, src=STATION_MAC):
        eth = self.robot_mac + src + struct.pack(">H", ETH_TYPE) + payload
        self.sock.sendto(eth, self.qemu)

    def poll(self, until):
        """Read frames until `until` (monotonic); the last STATUS is kept."""
        while True:
            left = until - time.monotonic()
            if left <= 0:
                return
            self.sock.settimeout(left)
            try:
                data, _ = self.sock.recvfrom(2048)
            except socket.timeout:
                return
            if len(data) < 14 + STATUS_LEN or struct.unpack(">H", data[12:14])[0] != ETH_TYPE:
                continue
            p = data[14:14 + STATUS_LEN]
            if p[:4] != b"AE\x01" + bytes([STATUS]):
                continue
            if not hmac.compare_digest(p[40:], tag(self.key, self.device, p[:40])):
                if not self.bad_status:
                    print(f"estop-inject: a STATUS frame whose tag does not verify under the derived key: "
                          f"{p.hex()} (this device's filter is {self.dev.hex()})")
                self.bad_status += 1
                continue
            boot, seq, challenge = struct.unpack(">IQI", p[8:24])
            self.robot_mac = data[6:12]
            self.status = {"boot": boot, "seq": seq, "challenge": challenge, "flags": p[24],
                           "arming": struct.unpack(">Q", p[32:40])[0]}
            if self.first_challenge is None:
                self.first_challenge = challenge

    def wait_flags(self, mask, want, secs, every=None):
        """Until STATUS shows (flags & mask) == want; `every()` is sent each 100 ms meanwhile."""
        end = time.monotonic() + secs
        while time.monotonic() < end:
            if every:
                every()
            self.poll(min(end, time.monotonic() + 0.1))
            if self.status and (self.status["flags"] & mask) == want:
                return True
        return False


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--seed", required=True, help="the 32-byte board seed the image carries")
    ap.add_argument("--listen", type=int, required=True, help="UDP port of this end of the dgram channel")
    ap.add_argument("--qemu", type=int, required=True, help="UDP port of QEMU's end")
    ap.add_argument("--device-id", default="00" * 16, help="the 32 hex digits of the image's device record")
    ap.add_argument("--boot-wait", type=float, default=180.0)
    ap.add_argument("--sequence", choices=("deadman", "flood", "release"), default="deadman")
    ap.add_argument("--operator-priv", help="the operator's 32-byte Ed25519 private key (release)")
    ap.add_argument("--refused-priv", help="release: the key whose warrant must be refused (default: a signature of zeros)")
    ap.add_argument("--nonce-base", type=int, default=0, help="release: the nonces start above this one")
    ap.add_argument("--wait-line", nargs=2, metavar=("FILE", "TEXT"), help="start the sequence once FILE holds TEXT")
    a = ap.parse_args()
    sys.stdout.reconfigure(line_buffering=True)

    seed = open(a.seed, "rb").read()
    device = bytes.fromhex(a.device_id)
    if len(device) != 16:
        print("estop-inject: FAIL --device-id is not 16 bytes")
        return 2
    key = hkdf(KEY_CONTEXT, hkdf(SEED_SALT, seed, b"keystore"), device)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", a.listen))
    st = Station(sock, ("127.0.0.1", a.qemu), key, device)

    def fail(msg):
        print(f"estop-inject: FAIL {msg}; last STATUS {st.status}")
        return 1

    end = time.monotonic() + a.boot_wait
    while st.status is None and time.monotonic() < end:
        st.poll(min(end, time.monotonic() + 1.0))
    if st.status is None:
        return fail("no STATUS frame from the robot")
    print(f"estop-inject: STATUS boot {st.status['boot']:08x} arming {st.status['arming']} flags {st.status['flags']}")
    if st.status["flags"] & LATCHED:
        return fail("the robot is latched before any stop")

    if a.wait_line:
        path, text = a.wait_line
        end = time.monotonic() + a.boot_wait
        while text.encode() not in open(path, "rb").read():
            if time.monotonic() >= end:
                return fail(f"the boot never said '{text}'")
            st.poll(time.monotonic() + 0.5)
        print(f"estop-inject: the boot said '{text}'")

    if a.sequence == "deadman":
        st.send(st.frame(STOP, st.status["arming"], reason=0x5A, bad=True))
        if st.wait_flags(LATCHED, LATCHED, 1.5):
            return fail("a STOP with a bad tag latched")
        print("estop-inject: a STOP with a bad tag was refused")

    def fresh_heartbeat():
        st.send(st.frame(HEARTBEAT, st.status["challenge"]))
    if not st.wait_flags(DEADMAN_ARMED, DEADMAN_ARMED, 5.0, every=fresh_heartbeat):
        return fail("heartbeats echoing the current challenge did not arm the dead-man")
    print("estop-inject: the dead-man armed")
    if a.sequence == "release":
        return release(st, fail, fresh_heartbeat, a.operator_priv, a.refused_priv, a.nonce_base)
    return flood(st, fail, fresh_heartbeat) if a.sequence == "flood" else deadman(st, fail)


def deadman(st, fail):
    stale = st.first_challenge
    def stale_heartbeat():
        st.send(st.frame(HEARTBEAT, stale))
    both = LATCHED | DEADMAN_FIRED
    if not st.wait_flags(both, both, 5.0, every=stale_heartbeat):
        return fail("heartbeats echoing a stale challenge kept the dead-man fed, or it fired without latching")
    print("estop-inject: stale heartbeats did not feed the dead-man; it latched the robot")
    print("estop-inject: PASS")
    return 0


def flood(st, fail, fresh_heartbeat):
    """Bursts of FLOOD_BURST frames every 10 ms, the station's heartbeat every
    50 ms and, from 0.3 s on, its STOP every 100 ms, until STATUS is latched."""
    FLOOD_BURST = 200
    forged = 10**9
    start = time.monotonic()
    first_stop = None
    sent = 0
    tick = 0
    while time.monotonic() - start < 8.0:
        boot = st.status["boot"]
        for i in range(FLOOD_BURST // 2):
            st.send(st.frame(STOP, 0, boot=boot ^ 0x5555, seq=forged), src=FLOODER_MAC)
            st.send(st.frame(STOP, 0, bad=True, seq=forged + 1), src=FLOODER_MAC)
            forged += 2
        sent += FLOOD_BURST
        if tick % 5 == 0:
            fresh_heartbeat()
        if time.monotonic() - start >= 0.3 and tick % 10 == 0:
            st.send(st.frame(STOP, st.status["arming"], reason=0x33))
            first_stop = first_stop or time.monotonic()
        tick += 1
        st.poll(time.monotonic() + 0.01)
        if st.status["flags"] & LATCHED:
            break
    if not st.status["flags"] & LATCHED:
        return fail(f"the station's STOP did not latch behind a flood of {sent} frames")
    if st.status["flags"] & DEADMAN_FIRED:
        return fail("the robot latched, but by its dead-man, not by the station's STOP")
    print(f"estop-inject: the station's STOP latched behind a flood of {sent} frames, "
          f"{(time.monotonic() - first_stop) * 1000:.0f} ms after its first STOP")
    held = st.status["arming"]
    end = time.monotonic() + 3.0
    while time.monotonic() < end and st.status["arming"] == held:
        st.send(st.frame(STOP, held, reason=0x34))
        fresh_heartbeat()
        st.poll(time.monotonic() + 0.3)
    if st.status["arming"] <= held:
        return fail(f"a STOP on the held latch did not arm it again (arming {held} -> {st.status['arming']})")
    print(f"estop-inject: a STOP on the held latch armed it again ({held} -> {st.status['arming']})")
    print("estop-inject: PASS")
    return 0


def release(st, fail, fresh_heartbeat, priv_path, refused_path, base):
    """Stops, a stale warrant, a forged one, the right one, a replay, the right one again."""
    if not priv_path:
        return fail("--operator-priv is required for the release sequence")
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError:
        return fail("the release sequence signs with the 'cryptography' package: pip install --require-hashes -r tools/build/requirements-build.txt")
    operator = Ed25519PrivateKey.from_private_bytes(open(priv_path, "rb").read())
    refused = Ed25519PrivateKey.from_private_bytes(open(refused_path, "rb").read()) if refused_path else None

    def warrant(arming, nonce, key=operator):
        msg = (RELEASE_CONTEXT + bytes([1]) + st.device + bytes([0]) + bytes(2)
               + arming.to_bytes(8, "big") + nonce.to_bytes(8, "big"))
        return key.sign(msg)

    def stop_until(cond, what):
        end = time.monotonic() + 3.0
        while time.monotonic() < end and not cond():
            st.send(st.frame(STOP, st.status["arming"], reason=0x35))
            fresh_heartbeat()
            st.poll(time.monotonic() + 0.2)
        if cond():
            return True
        fail(what)
        return False

    def hold(frame, secs=1.5):
        """Send `frame` once, keep the dead-man fed; True while the robot stays latched."""
        st.send(frame)
        end = time.monotonic() + secs
        while time.monotonic() < end:
            fresh_heartbeat()
            st.poll(time.monotonic() + 0.1)
            if not st.status["flags"] & LATCHED:
                return False
        return True

    def released_by(arming, nonce, sig):
        end = time.monotonic() + 4.0
        while time.monotonic() < end:
            st.send(st.release(arming, nonce, sig))
            for _ in range(3):
                fresh_heartbeat()
                st.poll(time.monotonic() + 0.1)
            if not st.status["flags"] & LATCHED:
                return True
        return False

    if not stop_until(lambda: st.status["flags"] & LATCHED, "a STOP did not latch the robot"):
        return 1
    a = st.status["arming"]
    stale = warrant(a, base + 1)
    if not stop_until(lambda: st.status["arming"] > a, "a STOP on the held latch did not move the arming"):
        return 1
    b = st.status["arming"]
    if not hold(st.release(a, base + 1, stale)):
        return fail(f"the operator's warrant for arming {a} released the latch at arming {b}")
    print(f"estop-inject: the warrant for arming {a} was refused at arming {b}")
    if not hold(st.release(b, base + 2, warrant(b, base + 2, refused) if refused else bytes(64))):
        return fail("a RELEASE whose signature is not the operator's released the latch")
    print(f"estop-inject: a RELEASE {'signed with the key no longer obeyed' if refused else 'with a forged signature'} was refused")
    right = warrant(b, base + 3)
    if not released_by(b, base + 3, right):
        return fail(f"the operator's warrant for arming {b} did not release the latch")
    print(f"estop-inject: the operator's warrant for arming {b} released the latch")
    if st.status["flags"] & DEADMAN_FIRED:
        return fail("the dead-man fired during the release sequence")
    if not stop_until(lambda: st.status["flags"] & LATCHED, "a STOP after the release did not latch"):
        return 1
    c = st.status["arming"]
    if not hold(st.release(b, base + 3, right)):
        return fail(f"the warrant for arming {b}, sent again, released the latch at arming {c}")
    print(f"estop-inject: the warrant for arming {b}, sent again, was refused at arming {c}")
    if not released_by(c, base + 4, warrant(c, base + 4)):
        return fail(f"the operator's warrant for arming {c} did not release the latch")
    print(f"estop-inject: the operator's warrant for arming {c} released the latch")
    print("estop-inject: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
