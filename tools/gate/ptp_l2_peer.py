#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""An IEEE 1588 grandmaster over Ethernet, on the far end of a QEMU `-netdev dgram`.

    ptp_l2_peer.py --listen PORT --qemu PORT [--domain N] [--deaf]
    ptp_l2_peer.py --self-test

One UDP datagram is one Ethernet frame. It announces itself, sends one-step Syncs to the PTP group
(01:1b:19:00:00:00, EtherType 0x88f7) and answers every Delay_Req, one line each. `--deaf` leaves them
unanswered: a slave then never measures an offset. It runs until it is killed.
"""
import argparse
import select
import socket
import struct
import sys
import time

GROUP = bytes.fromhex("011b19000000")
ETHERTYPE = 0x88F7
MAC = bytes.fromhex("525400a20001")
CLOCK = MAC[:3] + b"\xff\xfe" + MAC[3:]
PORT_ID = CLOCK + struct.pack(">H", 1)
SYNC, DELAY_REQ, DELAY_RESP, ANNOUNCE = 0x0, 0x1, 0x9, 0xB
# flagField: the PTP timescale, and a valid UTC offset.
FLAGS = 0x0008 | 0x0004
TAI_MINUS_UTC = 37
ANNOUNCE_LOG, SYNC_LOG = -1, -2


def stamp(ns):
    return (ns // 10**9).to_bytes(6, "big") + struct.pack(">I", ns % 10**9)


def tai_ns():
    return time.time_ns() + TAI_MINUS_UTC * 10**9


def message(kind, domain, seq, log, body):
    control = {SYNC: 0, DELAY_REQ: 1, DELAY_RESP: 3}.get(kind, 5)
    head = struct.pack(">BBHBBHq4x", kind, 2, 34 + len(body), domain, 0, FLAGS, 0)
    return head + PORT_ID + struct.pack(">HBb", seq, control, log) + body


def announce(domain, seq):
    body = bytes(10) + struct.pack(">hxBBBHB", TAI_MINUS_UTC, 128, 6, 0x21, 0x4E5D, 128) + CLOCK + struct.pack(">HB", 0, 0x20)
    return message(ANNOUNCE, domain, seq, ANNOUNCE_LOG, body)


def sync(domain, seq, ns):
    return message(SYNC, domain, seq, SYNC_LOG, stamp(ns))


def delay_resp(domain, seq, ns, requesting):
    return message(DELAY_RESP, domain, seq, 0, stamp(ns) + requesting)


def frame(msg):
    return GROUP + MAC + struct.pack(">H", ETHERTYPE) + msg


def request_of(data, domain):
    """(seq, requesting port, source MAC) of a Delay_Req of `domain`, or None."""
    msg = data[14:]
    if data[:6] != GROUP or data[12:14] != struct.pack(">H", ETHERTYPE) or len(msg) < 44:
        return None
    if msg[0] != DELAY_REQ or msg[1] & 0xF != 2 or msg[4] != domain:
        return None
    return struct.unpack(">H", msg[30:32])[0], msg[20:30], data[6:12]


def serve(args):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", args.listen))
    guest = ("127.0.0.1", args.qemu)

    def send(msg):
        try:
            sock.sendto(frame(msg), guest)
        except OSError:
            pass  # QEMU has not opened its end yet

    seq, due = 0, time.monotonic()
    while True:
        if time.monotonic() >= due:
            if seq % 2 == 0:
                send(announce(args.domain, seq // 2 & 0xFFFF))
            send(sync(args.domain, seq & 0xFFFF, tai_ns()))
            seq += 1
            due += 2.0**SYNC_LOG
        if not select.select([sock], [], [], max(0.0, due - time.monotonic()))[0]:
            continue
        try:
            data = sock.recv(2048)
        except OSError:
            continue  # the ICMP of a datagram sent before QEMU was there
        now = tai_ns()
        got = request_of(data, args.domain)
        if got is None:
            continue
        rseq, port, mac = got
        if not args.deaf:
            send(delay_resp(args.domain, rseq, now, port))
        print("[ptp-peer] Delay_Req %d from %s %s" % (rseq, mac.hex(":"), "left unanswered" if args.deaf else "answered"), flush=True)


def self_test():
    a, s, r = announce(3, 7), sync(3, 9, 5 * 10**9 + 6), delay_resp(3, 2, 10**9, b"slave-id\0\1")
    assert [len(a), len(s), len(r)] == [64, 44, 54]
    for m in (a, s, r):
        assert m[1] == 2 and m[4] == 3 and struct.unpack(">H", m[2:4])[0] == len(m) and m[20:30] == PORT_ID
        assert struct.unpack(">H", m[6:8])[0] == FLAGS
    assert struct.unpack(">h", a[44:46])[0] == TAI_MINUS_UTC and a[47] == 128 and a[53:61] == CLOCK and a[61:63] == b"\0\0"
    assert s[30:32] == b"\0\x09" and s[34:44] == b"\0\0\0\0\0\x05\0\0\0\x06" and s[33] == 0x100 + SYNC_LOG
    assert r[44:54] == b"slave-id\0\1"
    ask = GROUP + b"\2\0\0\0\0\1" + b"\x88\xf7" + message(DELAY_REQ, 3, 11, 0x7F, bytes(10))
    assert request_of(ask, 3) == (11, PORT_ID, b"\2\0\0\0\0\1")
    assert request_of(ask, 4) is None and request_of(frame(s), 3) is None and request_of(b"\xff" * 60, 3) is None
    print("ptp_l2_peer: self-test: ok")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--listen", type=int, help="UDP port of this end")
    ap.add_argument("--qemu", type=int, help="UDP port of QEMU's end")
    ap.add_argument("--domain", type=int, default=0)
    ap.add_argument("--deaf", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    if args.listen is None or args.qemu is None:
        ap.error("--listen and --qemu are both needed")
    return serve(args)


if __name__ == "__main__":
    sys.exit(main())
