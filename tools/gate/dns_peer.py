#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The whole network of one guest, on the far end of a QEMU `-netdev dgram`: a lease and a name server.

    dns_peer.py --listen PORT --qemu PORT --name NAME --address A.B.C.D [--nxdomain]
    dns_peer.py --self-test

One UDP datagram is one Ethernet frame. Every ARP question is answered with this end's address (it is the
router and the name server). DHCP gives the guest 10.0.2.15/24, router 10.0.2.2, name server 10.0.2.3.
A question for NAME's A record, sent to any address on port 53, is answered with ADDRESS; NAME's AAAA has
no record; any other name does not exist. `--nxdomain` says that of NAME too. One line per answer.
It runs until it is killed.
"""
import argparse
import select
import socket
import struct
import sys

MAC = bytes.fromhex("525400a20053")
GUEST, ROUTER, DNS, MASK = (socket.inet_aton(a) for a in ("10.0.2.15", "10.0.2.2", "10.0.2.3", "255.255.255.0"))
BROADCAST = b"\xff" * 6
ARP, IPV4, UDP = 0x0806, 0x0800, 17
DHCP_COOKIE = b"\x63\x82\x53\x63"
DISCOVER, OFFER, REQUEST, ACK = 1, 2, 3, 5
TYPE_A, TYPE_AAAA, CLASS_IN = 1, 28, 1
LEASE_S, TTL_S = 3600, 60


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f">{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def udp_frame(dst_mac, src_ip, dst_ip, sport, dport, payload):
    length = 8 + len(payload)
    pseudo = src_ip + dst_ip + struct.pack(">BBH", 0, UDP, length)
    csum = checksum(pseudo + struct.pack(">HHHH", sport, dport, length, 0) + payload) or 0xFFFF
    udp = struct.pack(">HHHH", sport, dport, length, csum) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, UDP, 0, src_ip, dst_ip)
    ip = ip[:10] + struct.pack(">H", checksum(ip)) + ip[12:]
    return dst_mac + MAC + struct.pack(">H", IPV4) + ip + udp


def arp_reply(frame):
    """The answer to an ARP request (any target address), or None."""
    if len(frame) < 42 or struct.unpack(">H", frame[12:14])[0] != ARP:
        return None
    htype, ptype, hlen, plen, op = struct.unpack(">HHBBH", frame[14:22])
    if (htype, ptype, hlen, plen, op) != (1, IPV4, 6, 4, 1):
        return None
    sha, spa, tpa = frame[22:28], frame[28:32], frame[38:42]
    body = struct.pack(">HHBBH", 1, IPV4, 6, 4, 2) + MAC + tpa + sha + spa
    return sha + MAC + struct.pack(">H", ARP) + body


def udp_of(frame):
    """(source MAC, source IP, destination IP, source port, destination port, payload) of a UDP frame, or None."""
    if len(frame) < 42 or struct.unpack(">H", frame[12:14])[0] != IPV4:
        return None
    ihl = (frame[14] & 0xF) * 4
    if frame[14] >> 4 != 4 or frame[23] != UDP or len(frame) < 14 + ihl + 8:
        return None
    sport, dport, length = struct.unpack(">HHH", frame[14 + ihl:14 + ihl + 6])
    payload = frame[14 + ihl + 8:14 + ihl + length]
    return frame[6:12], frame[26:30], frame[30:34], sport, dport, payload


def dhcp_reply(payload):
    """(reply payload, client MAC, kind) for a DISCOVER or a REQUEST, or None."""
    if len(payload) < 240 or payload[0] != 1 or payload[236:240] != DHCP_COOKIE:
        return None
    kind, i = None, 240
    while i < len(payload) and payload[i] != 255:
        if payload[i] == 0:
            i += 1
            continue
        if i + 1 >= len(payload):
            return None
        code, n = payload[i], payload[i + 1]
        if code == 53 and n == 1:
            kind = payload[i + 2]
        i += 2 + n
    answer = {DISCOVER: OFFER, REQUEST: ACK}.get(kind)
    if answer is None:
        return None
    xid, chaddr = payload[4:8], payload[28:44]
    head = struct.pack(">BBBB", 2, 1, 6, 0) + xid + b"\0\0\x80\0" + bytes(4) + GUEST + ROUTER + bytes(4) + chaddr
    opts = (bytes([53, 1, answer]) + bytes([54, 4]) + ROUTER + bytes([51, 4]) + struct.pack(">I", LEASE_S)
            + bytes([1, 4]) + MASK + bytes([3, 4]) + ROUTER + bytes([6, 4]) + DNS + b"\xff")
    return head + bytes(192) + DHCP_COOKIE + opts, chaddr[:6], answer


def question_of(query):
    """(id, flags, name, type, the question's bytes) of a one-question query, or None."""
    if len(query) < 17:
        return None
    qid, flags, qd = struct.unpack(">HHH", query[:6])
    if flags & 0x8000 or qd != 1:
        return None
    labels, i = [], 12
    while i < len(query) and query[i]:
        n = query[i]
        if n > 63 or i + 1 + n >= len(query):
            return None
        labels.append(query[i + 1:i + 1 + n].decode("ascii", "replace").lower())
        i += 1 + n
    if i + 5 > len(query):
        return None
    qtype, qclass = struct.unpack(">HH", query[i + 1:i + 5])
    if qclass != CLASS_IN:
        return None
    return qid, flags, ".".join(labels), qtype, query[12:i + 5]


def dns_reply(query, name, address, nxdomain):
    """(the answer, what it says) for a query, or None."""
    q = question_of(query)
    if q is None:
        return None
    qid, flags, asked, qtype, question = q
    ours = asked == name.lower() and not nxdomain
    rcode = 0 if ours else 3
    answers = b""
    if ours and qtype == TYPE_A:
        answers = b"\xc0\x0c" + struct.pack(">HHIH", TYPE_A, CLASS_IN, TTL_S, 4) + socket.inet_aton(address)
    head = struct.pack(">HHHHHH", qid, 0x8180 | (flags & 0x0100) | rcode, 1, 1 if answers else 0, 0, 0)
    said = (f"A {address}" if answers else "no record") if ours else "no such name"
    return head + question + answers, f"{'A' if qtype == TYPE_A else 'AAAA' if qtype == TYPE_AAAA else qtype} {asked}: {said}"


def answer(frame, name, address, nxdomain):
    """(the frame to send, the line to print) for one frame from the guest, or None."""
    reply = arp_reply(frame)
    if reply is not None:
        return reply, None
    u = udp_of(frame)
    if u is None:
        return None
    mac, src, dst, sport, dport, payload = u
    if dport == 67:
        d = dhcp_reply(payload)
        if d is None:
            return None
        body, client, kind = d
        line = f"[dns-peer] {'offer' if kind == OFFER else 'lease'} 10.0.2.15 to {client.hex(':')}"
        return udp_frame(client, ROUTER, b"\xff" * 4, 67, 68, body), line
    if dport == 53:
        d = dns_reply(payload, name, address, nxdomain)
        if d is None:
            return None
        body, said = d
        return udp_frame(mac, dst, src, 53, sport, body), f"[dns-peer] {said}"
    return None


def serve(args):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", args.listen))
    guest = ("127.0.0.1", args.qemu)
    while True:
        if not select.select([sock], [], [], 1.0)[0]:
            continue
        try:
            data = sock.recv(2048)
        except OSError:
            continue  # the ICMP of a datagram sent before QEMU was there
        out = answer(data, args.name, args.address, args.nxdomain)
        if out is None:
            continue
        frame, line = out
        try:
            sock.sendto(frame, guest)
        except OSError:
            pass
        if line:
            print(line, flush=True)


def query(qid, name, qtype):
    return struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + b"".join(
        bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack(">HH", qtype, CLASS_IN)


def self_test():
    guest_mac, guest_ip = bytes.fromhex("525400123456"), GUEST
    arp = BROADCAST + guest_mac + struct.pack(">H", ARP) + struct.pack(">HHBBH", 1, IPV4, 6, 4, 1) + guest_mac + guest_ip \
        + bytes(6) + DNS
    reply = arp_reply(arp)
    assert reply[:6] == guest_mac and reply[22:28] == MAC and reply[28:32] == DNS and reply[38:42] == guest_ip
    assert arp_reply(arp[:30]) is None
    discover = (struct.pack(">BBBB", 1, 1, 6, 0) + b"\x11\x22\x33\x44" + bytes(20) + guest_mac + bytes(10) + bytes(192)
                + DHCP_COOKIE + bytes([53, 1, DISCOVER, 255]))
    frame, line = answer(udp_frame(BROADCAST, bytes(4), b"\xff" * 4, 68, 67, discover), "x", "1.2.3.4", False)
    body = udp_of(frame)[5]
    assert body[4:8] == b"\x11\x22\x33\x44" and body[16:20] == GUEST and line.startswith("[dns-peer] offer 10.0.2.15")
    assert bytes([53, 1, OFFER]) in body[240:] and bytes([6, 4]) + DNS in body[240:]
    request = discover[:-2] + bytes([REQUEST, 255])
    assert "lease" in answer(udp_frame(BROADCAST, bytes(4), b"\xff" * 4, 68, 67, request), "x", "1.2.3.4", False)[1]
    ip = udp_frame(guest_mac, guest_ip, DNS, 4000, 53, b"")[14:34]
    assert checksum(ip) == 0, "the IPv4 header sums to zero"
    ask = udp_frame(MAC, guest_ip, DNS, 4000, 53, query(7, "release.test", TYPE_A))
    seg = ask[34:]
    assert checksum(guest_ip + DNS + struct.pack(">BBH", 0, UDP, len(seg)) + seg) == 0, "the UDP checksum holds"
    frame, line = answer(ask, "Release.Test", "192.0.2.7", False)
    body = udp_of(frame)[5]
    assert udp_of(frame)[1] == DNS and udp_of(frame)[4] == 4000
    assert struct.unpack(">HHHH", body[:8]) == (7, 0x8180, 1, 1) and body[-4:] == socket.inet_aton("192.0.2.7")
    assert line == "[dns-peer] A release.test: A 192.0.2.7"
    six = answer(udp_frame(MAC, guest_ip, DNS, 4000, 53, query(8, "release.test", TYPE_AAAA)), "release.test", "192.0.2.7", False)
    assert struct.unpack(">HHHH", udp_of(six[0])[5][:8]) == (8, 0x8180, 1, 0) and six[1].endswith("no record")
    for name, nx in (("other.test", False), ("release.test", True)):
        no = answer(udp_frame(MAC, guest_ip, DNS, 4000, 53, query(9, name, TYPE_A)), "release.test", "192.0.2.7", nx)
        assert struct.unpack(">HHHH", udp_of(no[0])[5][:8]) == (9, 0x8183, 1, 0) and no[1].endswith("no such name")
    assert answer(b"\0" * 20, "x", "1.2.3.4", False) is None
    print("dns_peer: self-test: ok")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--listen", type=int, help="UDP port of this end")
    ap.add_argument("--qemu", type=int, help="UDP port of QEMU's end")
    ap.add_argument("--name", default="release.test")
    ap.add_argument("--address", default="192.0.2.7")
    ap.add_argument("--nxdomain", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    if args.listen is None or args.qemu is None:
        ap.error("--listen and --qemu are both needed")
    return serve(args)


if __name__ == "__main__":
    sys.exit(main())
