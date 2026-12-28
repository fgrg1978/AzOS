#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The whole network of one guest, on the far end of a QEMU `-netdev dgram`: a lease and time servers.

    ntp_peer.py --listen PORT --qemu PORT --server A.B.C.D[:SKEW_S] [--server ...]
    ntp_peer.py --self-test

One UDP datagram is one Ethernet frame (the lease and ARP are tools/gate/dns_peer.py's). Each `--server` is an
NTPv4 server (RFC 5905, mode 4, stratum 2) at that address, answering with this host's clock plus SKEW_S
seconds: 0 is an honest server, anything else one that lies. One line per answer. It runs until it is killed.
"""
import argparse
import os
import select
import socket
import struct
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import dns_peer as net  # noqa: E402

NTP_PORT = 123
EPOCH_OFFSET = 2_208_988_800


def stamp(unix_s):
    """A 32.32 NTP timestamp of a Unix time in seconds."""
    whole = int(unix_s)
    return ((whole + EPOCH_OFFSET) & 0xFFFFFFFF) << 32 | int((unix_s - whole) * (1 << 32)) & 0xFFFFFFFF


def ntp_reply(request, skew_s, now):
    """The server's answer to a client request, or None."""
    if len(request) < 48 or request[0] & 7 != 3:
        return None
    origin = request[40:48]
    rx = stamp(now + skew_s)
    head = struct.pack(">BBbbII4s", (0 << 6) | (4 << 3) | 4, 2, 6, -20, 1 << 10, 1 << 10, b"GATE")
    return head + struct.pack(">Q", stamp(now + skew_s - 16)) + origin + struct.pack(">QQ", rx, stamp(now + skew_s))


def answer(frame, servers, now):
    """(the frame to send, the line to print) for one frame from the guest, or None. `servers`: address -> skew."""
    reply = net.arp_reply(frame)
    if reply is not None:
        return reply, None
    u = net.udp_of(frame)
    if u is None:
        return None
    mac, src, dst, sport, dport, payload = u
    if dport == 67:
        return net.answer(frame, "", "0.0.0.0", True)
    if dport != NTP_PORT or dst not in servers:
        return None
    body = ntp_reply(payload, servers[dst], now)
    if body is None:
        return None
    return net.udp_frame(mac, dst, src, NTP_PORT, sport, body), "[ntp-peer] %s answered, skew %+d s" % (socket.inet_ntoa(dst), servers[dst])


def parse_servers(specs):
    out = {}
    for spec in specs:
        addr, _, skew = spec.partition(":")
        out[socket.inet_aton(addr)] = int(skew or 0)
    return out


def serve(args):
    servers = parse_servers(args.server)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", args.listen))
    guest = ("127.0.0.1", args.qemu)
    while True:
        if not select.select([sock], [], [], 1.0)[0]:
            continue
        try:
            data = sock.recv(2048)
        except OSError:
            continue
        out = answer(data, servers, time.time())
        if out is None:
            continue
        frame, line = out
        try:
            sock.sendto(frame, guest)
        except OSError:
            pass
        if line:
            print(line, flush=True)


def self_test():
    guest_mac, guest_ip = bytes.fromhex("525400123456"), net.GUEST
    servers = parse_servers(["10.0.2.10", "10.0.2.12:3600"])
    request = bytes([0x23]) + bytes(39) + struct.pack(">Q", 0x1122334455667788)
    now = 1_800_000_000.25
    for addr, skew in (("10.0.2.10", 0), ("10.0.2.12", 3600)):
        frame, line = answer(net.udp_frame(net.MAC, guest_ip, socket.inet_aton(addr), 40000, NTP_PORT, request), servers, now)
        mac, src, dst, sport, dport, body = net.udp_of(frame)
        assert mac == net.MAC and src == socket.inet_aton(addr) and dst == guest_ip and (sport, dport) == (NTP_PORT, 40000)
        assert body[0] & 7 == 4 and (body[0] >> 3) & 7 == 4 and body[0] >> 6 == 0 and body[1] == 2
        assert body[24:32] == struct.pack(">Q", 0x1122334455667788), "the origin is the request's transmit stamp"
        rx, tx = struct.unpack(">QQ", body[32:48])
        assert rx and tx >= rx and (tx >> 32) - EPOCH_OFFSET == int(now) + skew
        assert line == "[ntp-peer] %s answered, skew %+d s" % (addr, skew)
    assert answer(net.udp_frame(net.MAC, guest_ip, socket.inet_aton("10.0.2.11"), 40000, NTP_PORT, request), servers, now) is None
    assert answer(net.udp_frame(net.MAC, guest_ip, socket.inet_aton("10.0.2.10"), 40000, NTP_PORT, bytes([0x24]) + bytes(47)), servers, now) is None
    assert answer(net.udp_frame(net.MAC, guest_ip, socket.inet_aton("10.0.2.10"), 40000, NTP_PORT, request[:47]), servers, now) is None
    discover = (struct.pack(">BBBB", 1, 1, 6, 0) + b"\x11\x22\x33\x44" + bytes(20) + guest_mac + bytes(10) + bytes(192)
                + net.DHCP_COOKIE + bytes([53, 1, net.DISCOVER, 255]))
    frame, line = answer(net.udp_frame(net.BROADCAST, bytes(4), b"\xff" * 4, 68, 67, discover), servers, now)
    assert net.udp_of(frame)[5][16:20] == net.GUEST and "offer" in line
    print("ntp_peer: self-test: ok")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--listen", type=int, help="UDP port of this end")
    ap.add_argument("--qemu", type=int, help="UDP port of QEMU's end")
    ap.add_argument("--server", action="append", default=[], help="A.B.C.D[:SKEW_S]")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    if args.listen is None or args.qemu is None or not args.server:
        ap.error("--listen, --qemu and at least one --server are needed")
    return serve(args)


if __name__ == "__main__":
    sys.exit(main())
