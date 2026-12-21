#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Check public NV definitions after a test TPM reset, before the next AzOS boot.

Pass the policy digests expected from the trusted fixture. The connected swtpm
data socket may also be supplied on stdin with '-'.
"""

import argparse
import hashlib
import socket
import struct
import sys

ROOT, FLOOR = 0x01500002, 0x01500001
ROOT_ATTRS = (1 << 3) | (1 << 14) | (1 << 19) | (1 << 31)
FLOOR_ATTRS = (1 << 3) | (2 << 4) | (1 << 18) | (1 << 25)
PLATFORM = (1 << 10) | (1 << 30)
WRITTEN = 1 << 29


def digest(value):
    data = bytes.fromhex(value)
    if len(data) != 32 or data == bytes(32):
        raise argparse.ArgumentTypeError("expected a SHA-256 policy digest")
    return data


def query(stream, command, params):
    stream.write(struct.pack(">HII", 0x8001, 10 + len(params), command) + params)
    stream.flush()
    tag, count, rc = struct.unpack(">HII", stream.read(10))
    if tag != 0x8001 or rc or not 10 <= count <= 4096:
        raise ValueError(f"TPM command {command:#x} failed")
    return stream.read(count - 10)


def verify(stream, index, attrs, size, policy):
    body = query(stream, 0x169, struct.pack(">I", index))  # NV_ReadPublic
    # The Name covers the entire TPMS_NV_PUBLIC, including dynamic attributes.
    for extra in (0, PLATFORM):
        area = struct.pack(">IHIH", index, 0x000B, attrs | WRITTEN | extra, 32) + policy + struct.pack(">H", size)
        name = b"\x00\x0b" + hashlib.sha256(area).digest()
        if body == struct.pack(">H", len(area)) + area + struct.pack(">H", len(name)) + name:
            return
    raise ValueError("unexpected NV policy, attributes, size or Name")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("socket")
    parser.add_argument("root_policy", type=digest)
    parser.add_argument("--floor-policy", type=digest)
    parser.add_argument("--owner", action="store_true", help="require ownerAuthSet in TPM_PT_PERMANENT")
    args = parser.parse_args()
    try:
        sock = socket.fromfd(0, socket.AF_UNIX, socket.SOCK_STREAM) if args.socket == "-" else socket.socket(socket.AF_UNIX)
        with sock:
            if args.socket != "-":
                sock.settimeout(10)
                sock.connect(args.socket)
            with sock.makefile("rwb") as stream:
                verify(stream, ROOT, ROOT_ATTRS, 32, args.root_policy)
                if args.floor_policy:
                    verify(stream, FLOOR, FLOOR_ATTRS, 8, args.floor_policy)
                if args.owner:
                    permanent = 0x200
                    props = query(stream, 0x17A, struct.pack(">III", 6, permanent, 1))
                    _, cap, count, prop, bits = struct.unpack(">BIIII", props)
                    if (cap, count, prop) != (6, 1, permanent) or not bits & 1:
                        raise ValueError("owner authorization is unset")
    except (OSError, ValueError, struct.error) as error:
        print(f"other-os: {error}", file=sys.stderr)
        return 1
    print("other-os: public NV definitions match the approved release")
    return 0


if __name__ == "__main__":
    sys.exit(main())
