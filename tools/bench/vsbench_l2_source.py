#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Frame source of vsbench's `nicq` lanes (`nicq-tx-pps`, `nicq-rx-pps`).

The other end of the guest's second NIC, a QEMU `-netdev dgram`: a UDP datagram
is an Ethernet frame. It reads and drops what the guest sends until a frame of
the lanes' EtherType asks it to start; then it sends 64-byte frames to that
frame's source, numbered from 0, as fast as it can, until the guest asks it to
stop or MAX_S pass. The protocol is `NICQ_*` in
userspace/bench/vsbench/src/bench_core.rs, which --self-test compares with this
file.

    vsbench_l2_source.py --port-file FILE --log FILE
    vsbench_l2_source.py --self-test

The port file gets "<port of this end> <port for QEMU's end>".
"""
import argparse
import os
import re
import select
import socket
import struct
import sys
import time

ETHERTYPE = b"\x88\xb6"
START, STOP, DATA = b"S", b"E", b"D"
MAC = b"\x02\x00\x00\x00\x00\x02"
# A 64-byte frame less its FCS.
FRAME = 60
# Frames between two looks at what the guest sent.
BURST = 32
MAX_S = 120


def asks(frame):
    """What a frame of the guest asks, and who asks: (START or STOP, MAC), or None."""
    if len(frame) < 15 or frame[12:14] != ETHERTYPE or frame[14:15] not in (START, STOP):
        return None
    return frame[14:15], frame[6:12]


def data(dst, seq):
    return (dst + MAC + ETHERTYPE + DATA + struct.pack(">I", seq & 0xFFFFFFFF)).ljust(FRAME, b"\0")


def recv(sock):
    try:
        return sock.recv(2048)
    except OSError:
        # QEMU does not listen, yet or any more.
        return b""


def flood(sock, qemu, dst):
    """Frames to `dst` until the guest says stop. How many numbers went, and in how long."""
    seq, t0 = 0, time.monotonic()
    while time.monotonic() - t0 < MAX_S:
        for _ in range(BURST):
            try:
                sock.sendto(data(dst, seq), qemu)
            except OSError:
                # The host's buffer is full: the number is a gap, which the guest counts as lost.
                time.sleep(0.0005)
            seq += 1
        while select.select([sock], [], [], 0)[0]:
            got = asks(recv(sock))
            if got and got[0] == STOP:
                return seq, time.monotonic() - t0
    return seq, time.monotonic() - t0


def pair():
    """This end's socket, and a free port for QEMU's."""
    ours, theirs = (socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2))
    for s in (ours, theirs):
        s.bind(("127.0.0.1", 0))
    port = theirs.getsockname()[1]
    theirs.close()
    return ours, port


def self_test():
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "../../userspace/bench/vsbench/src/bench_core.rs")) as f:
        core = f.read()

    def const(name):
        return re.search(r"pub const %s: [^=]+ = ([^;]+);" % name, core).group(1)

    want = {
        "NICQ_ETHERTYPE": "[0x%02x, 0x%02x]" % tuple(ETHERTYPE),
        "NICQ_START": "b'%s'" % START.decode(),
        "NICQ_STOP": "b'%s'" % STOP.decode(),
        "NICQ_DATA": "b'%s'" % DATA.decode(),
        "NICQ_FRAME": str(FRAME),
    }
    bad = [n for n, v in want.items() if const(n) != v]
    mac = ":".join(re.findall(r"0x(..)", const("NICQ_MAC")))
    with open(os.path.join(here, "vsbench_nicq.sh")) as f:
        if "netdev=nq1,mac=%s" % mac not in f.read():
            bad.append("NICQ_MAC is not the MAC of the NIC this end is wired to")
    guest = b"\x52\x54\x00\x12\x34\x57"
    frame = (MAC + guest + ETHERTYPE + START).ljust(FRAME, b"\0")
    if asks(frame) != (START, guest):
        bad.append("a start is not understood")
    if asks(data(guest, 1)) or asks(b""):
        bad.append("a frame that asks nothing is taken for a request")
    # Over real sockets: numbered from 0, to the one that asked, and it stops.
    ours, _ = pair()
    with ours, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as qemu:
        qemu.bind(("127.0.0.1", 0))
        qemu.settimeout(5)
        qemu.sendto(frame[:14] + STOP + frame[15:], ours.getsockname())
        sent, _ = flood(ours, qemu.getsockname(), guest)
        got = [qemu.recv(2048) for _ in range(2)]
    if sent % BURST or sent >= BURST * 1000:
        bad.append("a stop is not heeded (%d frames)" % sent)
    if got != [data(guest, 0), data(guest, 1)] or got[0][:6] != guest or len(got[0]) != FRAME:
        bad.append("the frames are not the guest's in order")
    for b in bad:
        print("vsbench_l2_source: self-test: %s" % b, file=sys.stderr)
    return 1 if bad else 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port-file")
    ap.add_argument("--log")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    if a.self_test:
        return self_test()
    if not (a.port_file and a.log):
        ap.error("--port-file and --log are needed")
    sock, port = pair()
    with open(a.log, "a", buffering=1) as log:
        with open(a.port_file + ".tmp", "w") as f:
            f.write("%d %d\n" % (sock.getsockname()[1], port))
        # Renamed into place: the reader never sees half of it.
        os.replace(a.port_file + ".tmp", a.port_file)
        while True:
            got = asks(recv(sock))
            if got and got[0] == START:
                n, s = flood(sock, ("127.0.0.1", port), got[1])
                log.write("sent=%d wall_ms=%d\n" % (n, s * 1000))


if __name__ == "__main__":
    sys.exit(main())
