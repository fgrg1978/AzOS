# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Synthetic swtpm frames. The protection bits belong to a particular session handle."""

import struct
import unittest

from swtpm_bus import check


def b2(data):
    return struct.pack(">H", len(data)) + data


def frame(direction, tag, code, body):
    data = struct.pack(">HII", tag, len(body) + 10, code) + body
    return [f" SWTPM_IO_{direction}: length {len(data)}", data.hex(" ")]


def exchange(code, cmd, rsp, sessions=True):
    tag = 0x8002 if sessions else 0x8001
    return frame("Read", tag, code, cmd) + frame("Write", tag, 0, rsp)


def trace(salt=b"test salt", read_flags=0x40, write_flags=0x20, handle=0x02000000, write_rc=0,
          write_response=None, read_response=None):
    nonce = b2(bytes(32))
    start = struct.pack(">II", 0x80000000, 0x40000007) + nonce + b2(salt) + bytes.fromhex("00 0006 0080 0043 000b")
    log = exchange(0x176, start, struct.pack(">I", 0x02000000) + nonce, sessions=False)

    def transfer(code, flags, params, response):
        auth = struct.pack(">I", handle) + nonce + bytes([flags | 1]) + b2(bytes(32))
        cmd = struct.pack(">III", 0x01500002, 0x01500002, len(auth)) + auth + params
        if code == 0x137 and write_rc:
            return frame("Read", 0x8002, code, cmd) + frame("Write", 0x8001, write_rc, b"")
        response_auth = write_response if code == 0x137 else read_response
        if response_auth is None:
            response_auth = nonce + b"\x01" + b2(bytes(32))
        return exchange(code, cmd, struct.pack(">I", len(response)) + response + response_auth)

    return (log + transfer(0x137, write_flags, b2(bytes(32)) + bytes(2), b"")
            + transfer(0x14e, read_flags, bytes.fromhex("0020 0000"), b2(bytes(32))))


class BusPolicy(unittest.TestCase):
    def test_marker_in_failed_transfer(self):
        marker = b"public swtpm fixture"
        self.assertEqual(check(trace(), marker), 1)
        refused = frame("Read", 0x8002, 0x137, marker) + frame("Write", 0x8001, 0x101, b"")
        with self.assertRaises(PermissionError):
            check(trace() + refused, marker)

    def test_salted_encryption_both_directions(self):
        self.assertEqual(check(trace()), 1)
        for settings in (dict(salt=b""), dict(handle=0x02000001), dict(read_flags=0x20), dict(write_flags=0x40)):
            with self.subTest(settings=settings), self.assertRaises(PermissionError):
                check(trace(**settings))

    def test_response_requires_the_salted_nonce_and_mac(self):
        for field in ("write_response", "read_response"):
            for nonce, mac in [(bytes(32), b""), (bytes(16), bytes(32))]:
                with self.subTest(field=field), self.assertRaises(PermissionError):
                    check(trace(**{field: b2(nonce) + b"\x01" + b2(mac)}))

    def test_consumed_session_cannot_cover_the_next_transfer(self):
        with self.assertRaises(PermissionError):
            check(trace(write_response=b2(bytes(32)) + b"\x00" + b2(bytes(32))))

    def test_rejected_write_still_crosses_the_bus(self):
        with self.assertRaises(PermissionError):
            check(trace(write_flags=0, write_rc=0x148))

    def test_marker_checked_on_the_whole_transcript(self):
        marker = b"public canary payload"
        log = trace()
        self.assertEqual(check(log, marker), 1)
        with self.assertRaises(PermissionError):
            check(log + exchange(0x17b, b"\x00\x15", b2(marker), sessions=False), marker)

    def test_plain_root_read_is_a_violation_not_bad_evidence(self):
        cmd = struct.pack(">II", 0x01500002, 0x01500002) + bytes.fromhex("0020 0000")
        plain = exchange(0x14e, cmd, struct.pack(">I", 34) + b2(bytes(32)), sessions=False)
        with self.assertRaises(PermissionError):
            check(trace() + plain)

    def test_boot_without_root_transfer(self):
        idle = exchange(0x144, bytes.fromhex("0000"), b"", sessions=False)
        self.assertEqual(check(idle, need_read=False), 0)
        with self.assertRaises(ValueError):
            check(idle)
        with self.assertRaises(ValueError):
            check([], need_read=False)
        with self.assertRaises(PermissionError):
            check(trace(salt=b"") + idle, need_read=False)

    def test_idle_boot_still_binds_what_crossed(self):
        self.assertEqual(check([], need_read=False, idle_ok=True), 0)
        with self.assertRaises(ValueError):
            check([], idle_ok=True)
        with self.assertRaises(PermissionError):
            check(trace(salt=b""), need_read=False, idle_ok=True)

    def test_incomplete_evidence(self):
        for log in ([], trace()[:-4], trace()[:-2], trace()[:-1]):
            with self.assertRaises(ValueError):
                check(log)


if __name__ == "__main__":
    unittest.main()
