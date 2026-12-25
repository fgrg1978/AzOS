#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""What a guest whose network card was replaced said on the wire (QEMU `-object filter-dump`).

    dhcp_capture.py CAPTURE --configured IPV4 FIRST_MAC SECOND_MAC

Prints why the capture is wrong, or nothing: each card asks for a lease (DISCOVER) and is given one (ACK), and once the
first is given no frame of the guest carries the configured address again. Exit 0 when it is right.
"""
import argparse
import struct
import sys
from ipaddress import IPv4Address

ETH, IPV4, ARP, UDP = 14, 0x0800, 0x0806, 17
DISCOVER, ACK = 1, 5
OPTIONS = 240


def frames(data):
    magic = data[:4]
    order = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">"}.get(magic)
    if order is None:
        raise ValueError("no pcap file")
    at = 24
    while at + 16 <= len(data):
        kept = struct.unpack(order + "I", data[at + 8:at + 12])[0]
        yield data[at + 16:at + 16 + kept]
        at += 16 + kept


def dhcp(frame):
    """(message type, client MAC) of a DHCP frame, or None."""
    ip = frame[ETH:]
    if frame[12:14] != IPV4.to_bytes(2, "big") or len(ip) < 20 or ip[9] != UDP:
        return None
    udp = ip[(ip[0] & 15) * 4:]
    if len(udp) < 8 + OPTIONS or not {67, 68} >= {int.from_bytes(udp[:2], "big"), int.from_bytes(udp[2:4], "big")}:
        return None
    bootp, at = udp[8:], OPTIONS
    while at + 2 < len(bootp) and bootp[at] != 255:
        if bootp[at] == 0:
            at += 1
            continue
        if bootp[at] == 53:
            return bootp[at + 2], bootp[28:34]
        at += 2 + bootp[at + 1]
    return None


def sender(frame):
    """The IPv4 address a frame says it comes from."""
    kind = int.from_bytes(frame[12:14], "big")
    at = {IPV4: ETH + 12, ARP: ETH + 14}.get(kind)
    return None if at is None or len(frame) < at + 4 else frame[at:at + 4]


def judge(data, macs, configured):
    asked, given = set(), set()
    for f in frames(data):
        said = dhcp(f)
        if f[6:12] in macs and given and sender(f) == configured.packed:
            return f"the guest went back to {configured} with a lease in hand"
        if said and said[0] == DISCOVER:
            asked.add(said[1])
        if said and said[0] == ACK:
            given.add(said[1])
    for name, mac in zip(("first", "second"), macs):
        if mac not in asked:
            return f"no DISCOVER from the {name} card"
        if mac not in given:
            return f"no lease for the {name} card"
    return None


def main(argv):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("capture")
    p.add_argument("--configured", type=IPv4Address, required=True)
    p.add_argument("macs", nargs=2, type=lambda m: bytes.fromhex(m.replace(":", "")))
    a = p.parse_args(argv)
    try:
        with open(a.capture, "rb") as f:
            why = judge(f.read(), a.macs, a.configured)
    except (OSError, ValueError) as e:
        why = str(e)
    if why:
        print(why)
    return 1 if why else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
