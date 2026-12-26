#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Check root transfers in a level-20 swtpm test log. Only the verdict is printed."""

import argparse
import re
import struct
import sys

ROOT = 0x01500002
NV_READ, NV_WRITE = 0x14E, 0x137
START_AUTH_SESSION, FLUSH_CONTEXT, STARTUP = 0x176, 0x165, 0x144
HMAC, DECRYPT, ENCRYPT = 0x02, 0x20, 0x40
HEADER = re.compile(r"\s*SWTPM_IO_(Read|Write): length (\d+)\b")


def frames(lines):
    lines = iter(lines)
    for line in lines:
        match = HEADER.match(line)
        if not match:
            continue
        size = int(match[2])
        frame = bytearray()
        while len(frame) < size:
            row = next(lines, "").strip()
            if not re.fullmatch(r"(?:[a-fA-F0-9]{2}\s*)+", row):
                raise ValueError("incomplete swtpm frame")
            frame.extend(bytes.fromhex(row))
        if len(frame) != size or size < 10 or int.from_bytes(frame[2:6], "big") != size:
            raise ValueError("bad TPM frame length")
        yield match[1], frame


def tpm2b(data, offset):
    size, = struct.unpack_from(">H", data, offset)
    end = offset + 2 + size
    if end > len(data):
        raise ValueError("truncated TPM2B")
    return data[offset + 2:end], end


def auth_sessions(cmd):
    size, = struct.unpack_from(">I", cmd, 18)
    if 22 + size > len(cmd):
        raise ValueError("truncated authorization area")
    area = cmd[22:22 + size]
    pos = 0
    while pos < len(area):
        handle, = struct.unpack_from(">I", area, pos)
        _, pos = tpm2b(area, pos + 4)
        attrs, = struct.unpack_from("B", area, pos)
        mac, pos = tpm2b(area, pos + 1)
        yield handle, attrs, len(mac)


def check(lines, marker=None, need_read=True, idle_ok=False):
    events = iter(frames(lines))
    salted = set()
    reads = seen = 0
    for direction, cmd in events:
        seen += 1
        reply = next(events, None)
        if direction != "Read" or reply is None or reply[0] != "Write":
            raise ValueError("missing command or response")
        rsp = reply[1]
        # A failed command still crossed the bus.
        if marker is not None and (marker in cmd or marker in rsp):
            raise PermissionError("test marker visible on the bus")
        cc, = struct.unpack_from(">I", cmd, 6)
        # A refused write has already put its command parameters on the bus.
        if rsp[6:10] != bytes(4) and cc != NV_WRITE:
            continue
        if cc == STARTUP:
            salted.clear()
        elif cc == 0x161:  # ContextLoad may reuse a handle from a closed session.
            salted.discard(struct.unpack_from(">I", rsp, 10)[0])
        elif cc == FLUSH_CONTEXT:
            salted.discard(struct.unpack_from(">I", cmd, 10)[0])
        elif cc == START_AUTH_SESSION:
            handle, = struct.unpack_from(">I", rsp, 10)
            salted.discard(handle)
            _, pos = tpm2b(cmd, 18)
            salt, pos = tpm2b(cmd, pos)
            # HMAC, AES-128-CFB, SHA-256. A null tpmKey cannot protect a salt.
            if (handle >> 24 == HMAC and cmd[10:14] != bytes.fromhex("40000007")
                    and salt and cmd[pos:] == bytes.fromhex("00 0006 0080 0043 000b")):
                salted.add(handle)
        elif cc in (NV_READ, NV_WRITE) and struct.unpack_from(">I", cmd, 14)[0] == ROOT:
            flag = ENCRYPT if cc == NV_READ else DECRYPT
            if cmd[:2] != b"\x80\x02":
                raise PermissionError("root transfer without salted parameter encryption")
            sessions = list(auth_sessions(cmd))
            protected = [i for i, (h, attrs, n) in enumerate(sessions)
                         if h in salted and attrs & flag and n == 32]
            if len(protected) != 1:
                raise PermissionError("root transfer without salted parameter encryption")
            if rsp[6:10] != bytes(4):
                continue
            size, = struct.unpack_from(">I", rsp, 10)
            pos = 14 + size
            if rsp[:2] != b"\x80\x02" or pos > len(rsp):
                raise ValueError("invalid root transfer response")
            # Response authorizations are positional and carry no session handle.
            for i, (handle, _, _) in enumerate(sessions):
                nonce, pos = tpm2b(rsp, pos)
                attrs, = struct.unpack_from("B", rsp, pos)
                mac, pos = tpm2b(rsp, pos + 1)
                if i == protected[0] and (len(nonce) != 32 or len(mac) != 32):
                    raise PermissionError("missing salted response authorization")
                if not attrs & 1:
                    salted.discard(handle)
            if pos != len(rsp):
                raise ValueError("trailing response authorization")
            if cc == NV_READ:
                data, end = tpm2b(rsp, 14)
                if end != 14 + size or len(data) != 32:
                    raise ValueError("incomplete root read")
                reads += 1
    if not seen and not idle_ok:
        raise ValueError("no TPM command in the log")
    if need_read and not reads:
        raise ValueError("no successful root read")
    return reads


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=argparse.FileType("r"))
    parser.add_argument("--absent", metavar="HEX", help="public test marker expected to be absent in every frame")
    parser.add_argument("--no-root-read", action="store_true",
                        help="a boot that may never read the root: the policy still binds every root transfer")
    parser.add_argument("--idle-ok", action="store_true", help="a boot that may send the TPM no command")
    args = parser.parse_args()
    try:
        marker = bytes.fromhex(args.absent) if args.absent is not None else None
        if marker == b"":
            parser.error("the test marker must have at least one byte")
        reads = check(args.log, marker, not args.no_root_read, args.idle_ok)
    except PermissionError as error:
        print(f"bus: {error}", file=sys.stderr)
        return 1
    except (ValueError, struct.error):
        print("bus: missing or malformed test evidence", file=sys.stderr)
        return 2
    print(f"bus: {reads} encrypted root read(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
