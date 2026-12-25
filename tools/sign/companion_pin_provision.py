#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""companion_pin_provision.py — write the board seed record on a disk image and give the robot pin to pair with.

The kernel reads the board seed from
a reserved sector past the end of the FAT32 volume (`kernel/src/reserved_tail.rs`:
the last TAIL_SECTORS sectors of the medium, or the AzOS records partition
of a GPT medium, `tools/image/azos_records.py`; `LINK_KEY` = 0 is the sector this
tool touches), which the USB mass-storage export cannot address:

    tools/sign/companion_pin_provision.py $AZOS_OUT/build/disk.img SEEDFILE [--robot-pin-out FILE|-] [--user-code-out FILE|-]

SEEDFILE holds the 32 raw seed bytes. The kernel derives one key per use from it
(`crates/core/crypto/src/board_seed.rs`). `--robot-pin-out` writes the robot's static public
key, 64 hex digits (`-`: to stdout): the pin the companion's operator registers for the `Noise_IK` link
(`tools/gate/link_peer.py`). Only that public half leaves the board; the static private
key stays behind `LinkKey::link_dh`. The companion's own pin is the signed topology's
`[peer.companion] noise_pk`: the tool never writes it. `--user-code-out` writes the code asked of the device's first
user (Kconfig CONSOLE_FIRST_USER): it goes on the device's label, with no copy kept. The device never shows it.
Every run also seals "no user yet" with the seed, in the device sector: a user the device made is gone, and without
that record the console asks for none.

Record format (one sector; see `crates/core/crypto/src/secure_channel.rs`
`link_key_record_decode`):
    0   4   magic "KLNK"
    4   1   version 1
    5  32   key
    37  4   first 4 bytes of SHA-256(bytes 0..37)

The kernel refuses a sector that does not hold this record (a raw key, a torn
write, filesystem data) and leaves the link down. Only an image FILE is handled
(the size comes from the file).
"""
import argparse
import hashlib
import hmac
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402,F401  (every tools/ module directory on sys.path)
from azos_records import DEVICE_COPIES, SECTOR, change_pair, records_start  # noqa: E402

LINK_KEY_SECTOR = 0
# The first user's record in the device sector (`crates/core/topology/src/first_user.rs`).
FIRST_USER_AT = 128
MAGIC = b"KLNK"
VERSION = 1
KEY_BYTES = 32
SEED_SALT = b"azos board seed v1"
FIRST_USER_LABEL = b"azos first user v1"
CODE_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
ROBOT_STATIC_LABEL = b"azos-companion-link-v3 robot static"


def record(key: bytes) -> bytes:
    assert len(key) == KEY_BYTES
    body = MAGIC + bytes([VERSION]) + key
    return body + hashlib.sha256(body).digest()[:4]


def derive(seed: bytes, label: bytes) -> bytes:
    """HKDF-SHA256(SEED_SALT, seed, label), one block: `board_seed::derive`."""
    prk = hmac.new(SEED_SALT, seed, hashlib.sha256).digest()
    return hmac.new(prk, label + b"\x01", hashlib.sha256).digest()


def robot_pin(seed: bytes) -> bytes:
    """The X25519 public key of `board_seed::derive(seed, Use::RobotStatic)`: what `link_dh` answers for the base point."""
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    return X25519PrivateKey.from_private_bytes(derive(seed, ROBOT_STATIC_LABEL)).public_key().public_bytes_raw()


def nobody_record(seed: bytes) -> bytes:
    """`first_user::nobody`: the device has made no user yet, sealed with the keystore root of this seed."""
    seal = hkdf(FIRST_USER_LABEL, derive(seed, b"keystore"), b"seal")
    body = b"KFUS" + bytes([1, 0, 0, 0]) + bytes(4 + 16 + 32)
    return body + hmac.new(seal, body, hashlib.sha256).digest()


def hkdf(salt: bytes, ikm: bytes, info: bytes) -> bytes:
    return hmac.new(hmac.new(salt, ikm, hashlib.sha256).digest(), info + b"\x01", hashlib.sha256).digest()


def user_code(seed: bytes) -> str:
    """The device's code as its label shows it: `keystore::first_user_code` of the keystore root, twelve characters of
    Crockford's base 32 (`azos_login::parse_code` reads it back)."""
    code = int.from_bytes(hkdf(FIRST_USER_LABEL, derive(seed, b"keystore"), b"code")[:8], "big") >> 4
    text = "".join(CODE_ALPHABET[code >> shift & 31] for shift in range(55, -1, -5))
    return "-".join(text[i:i + 4] for i in range(0, 12, 4))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("image")
    ap.add_argument("keyfile", help=f"the {KEY_BYTES} raw seed bytes; `random` draws them and keeps no copy")
    ap.add_argument("--user-code-out", help="write the code for the device's first user (for its label) here; - for stdout")
    ap.add_argument("--robot-pin-out", help="write the robot's static public key (64 hex digits) here; - for stdout")
    a = ap.parse_args()

    if a.keyfile == "random":
        key = os.urandom(KEY_BYTES)
    else:
        with open(a.keyfile, "rb") as f:
            key = f.read()
    if len(key) != KEY_BYTES or key == bytes(KEY_BYTES):
        print(f"{a.keyfile}: want {KEY_BYTES} bytes, not all zero (got {len(key)})", file=sys.stderr)
        return 2
    lba = records_start(a.image) + LINK_KEY_SECTOR
    with open(a.image, "r+b") as f:
        f.seek(lba * SECTOR)
        f.write(record(key).ljust(SECTOR, b"\0"))
        nobody = nobody_record(key)
        change_pair(f, lba - LINK_KEY_SECTOR, DEVICE_COPIES,
                    lambda s: s[:FIRST_USER_AT] + nobody + s[FIRST_USER_AT + len(nobody):])
    if a.user_code_out == "-":
        print(user_code(key))
    elif a.user_code_out:
        with open(a.user_code_out, "w") as f:
            f.write(user_code(key) + "\n")
    if a.robot_pin_out == "-":
        print(robot_pin(key).hex())
    elif a.robot_pin_out:
        with open(a.robot_pin_out, "w") as f:
            f.write(robot_pin(key).hex() + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
