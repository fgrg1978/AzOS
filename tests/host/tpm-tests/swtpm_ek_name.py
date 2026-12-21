#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Print the SHA-256 of the endorsement key's public area of a test swtpm (64 hex digits).

This is the value of KEYSTORE_TPM_EK_NAME. Run it against a TPM trusted at that moment: a
swtpm started with `--server type=unixio,path=<socket> --flags not-need-init` on its state
directory, then stopped before QEMU's own swtpm uses the same directory.
"""

import hashlib
import socket
import struct
import sys

RH_ENDORSEMENT, RS_PW = 0x4000000B, 0x40000009
TEMPLATE = bytes.fromhex(
    "0023" "000b" "000300b2" "0020"
    "837197674484b3f81a90cc8d46a5d724fd52d76e06520b64f2a1da1b331469aa"
    "0006" "0080" "0043" "0010" "0003" "0010"
)
UNIQUE = struct.pack(">H", 32) + bytes(32) + struct.pack(">H", 32) + bytes(32)


def exchange(stream, tag, command, body):
    stream.write(struct.pack(">HII", tag, 10 + len(body), command) + body)
    stream.flush()
    _, size, rc = struct.unpack(">HII", stream.read(10))
    if rc:
        raise ValueError(f"TPM command {command:#x} answered {rc:#x}")
    return stream.read(size - 10)


def main():
    sock = socket.socket(socket.AF_UNIX)
    sock.settimeout(10)
    sock.connect(sys.argv[1])
    with sock, sock.makefile("rwb") as stream:
        exchange(stream, 0x8001, 0x144, struct.pack(">H", 0))
        public = TEMPLATE + UNIQUE
        auth = struct.pack(">IHBH", RS_PW, 0, 1, 0)
        body = (struct.pack(">I", RH_ENDORSEMENT) + struct.pack(">I", len(auth)) + auth
                + struct.pack(">HI", 4, 0) + struct.pack(">H", len(public)) + public
                + struct.pack(">HI", 0, 0))
        rsp = exchange(stream, 0x8002, 0x131, body)
    (size,) = struct.unpack_from(">H", rsp, 8)
    print(hashlib.sha256(rsp[10:10 + size]).hexdigest())


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, struct.error) as error:
        sys.exit(f"ek_name: {error}")
