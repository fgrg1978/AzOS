#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""estop_inject.py — the operator's end of the e-stop ingress over raw Ethernet.

The gate row "aarch64: e-stop ingress over raw Ethernet" (tools/gate/ci_check.sh)
boots a robot kernel with Kconfig ESTOP_INGRESS, ESTOP_INGRESS_ETH and
ESTOP_DEADMAN_LATCH whose virtio-net is a QEMU `-netdev dgram` channel: every
datagram on it is one Ethernet frame. This tool sits on the other end, with the
board seed the row wrote into the image, and plays the station:

  1. waits for the robot's STATUS (EtherType 0x88B5, kind 0x81) and checks its
     tag under the stop key it derives from the seed, as the kernel does:
     root = HKDF(salt "azos keystore root v1", seed, "boot"),
     key  = HKDF(salt "AZOS-ESTOP-KEY-v1", root, device id) (the image's
     device record, `--device-id`; the all-zero id of a development image
     without one);
  2. sends a STOP with a bad tag: STATUS must stay unlatched;
  3. sends a valid STOP: STATUS must turn latched;
  4. sends heartbeats echoing the current challenge: the dead-man arms;
  5. sends heartbeats echoing a stale challenge only: the dead-man must fire.

Exit 0 and `estop-inject: PASS` only when every step saw what it waits for.
Frame layout: rfcs/design-estop-without-tcp.md section 3; the kernel side is
crates/core/actuation/src/estop_ingress.rs. Standard library only.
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
ROOT_LABEL = b"azos keystore root v1"
STOP, HEARTBEAT, STATUS = 1, 2, 0x81
LATCHED, DEADMAN_ARMED, DEADMAN_FIRED = 1, 2, 4
STATION_MAC = bytes.fromhex("020000000099")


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

    def frame(self, kind, ctx, reason=0, bad=False):
        self.seq += 1
        body = b"AE" + bytes([1, kind]) + self.dev + struct.pack(">IQI", self.status["boot"], self.seq, ctx)
        body += bytes([reason]) + bytes(7)
        t = bytearray(tag(self.key, self.device, body))
        if bad:
            t[0] ^= 0x80
        return body + bytes(t)

    def send(self, payload):
        eth = self.robot_mac + STATION_MAC + struct.pack(">H", ETH_TYPE) + payload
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
            if len(data) < 14 + 48 or struct.unpack(">H", data[12:14])[0] != ETH_TYPE:
                continue
            p = data[14:14 + 48]
            if p[:4] != b"AE\x01" + bytes([STATUS]):
                continue
            if not hmac.compare_digest(p[32:], tag(self.key, self.device, p[:32])):
                if not self.bad_status:
                    print(f"estop-inject: a STATUS frame whose tag does not verify under the derived key: "
                          f"{p.hex()} (this device's filter is {self.dev.hex()})")
                self.bad_status += 1
                continue
            boot, seq, challenge = struct.unpack(">IQI", p[8:24])
            self.robot_mac = data[6:12]
            self.status = {"boot": boot, "seq": seq, "challenge": challenge, "flags": p[24],
                           "arming": struct.unpack(">I", p[25:29])[0]}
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
    a = ap.parse_args()

    seed = open(a.seed, "rb").read()
    device = bytes.fromhex(a.device_id)
    if len(device) != 16:
        print("estop-inject: FAIL --device-id is not 16 bytes")
        return 2
    key = hkdf(KEY_CONTEXT, hkdf(ROOT_LABEL, seed, b"boot"), device)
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

    st.send(st.frame(STOP, st.status["arming"], reason=0x5A, bad=True))
    if st.wait_flags(LATCHED, LATCHED, 1.5):
        return fail("a STOP with a bad tag latched")
    print("estop-inject: a STOP with a bad tag was refused")

    st.send(st.frame(STOP, st.status["arming"], reason=0x5A))
    if not st.wait_flags(LATCHED, LATCHED, 5.0):
        return fail("a valid STOP did not latch")
    print("estop-inject: a valid STOP latched")

    def fresh_heartbeat():
        st.send(st.frame(HEARTBEAT, st.status["challenge"]))
    if not st.wait_flags(DEADMAN_ARMED, DEADMAN_ARMED, 5.0, every=fresh_heartbeat):
        return fail("heartbeats echoing the current challenge did not arm the dead-man")
    print("estop-inject: the dead-man armed")

    stale = st.first_challenge
    def stale_heartbeat():
        st.send(st.frame(HEARTBEAT, stale))
    if not st.wait_flags(DEADMAN_FIRED, DEADMAN_FIRED, 5.0, every=stale_heartbeat):
        return fail("heartbeats echoing a stale challenge kept the dead-man fed")
    print("estop-inject: stale heartbeats did not feed the dead-man; it fired")
    print("estop-inject: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
