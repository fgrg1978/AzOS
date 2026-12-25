#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""operator_handover.py: the `[operator]` section that changes the key which releases the emergency stop of one device.

    operator_handover.py sign    --previous HEX --new HEX --sequence N --device-id HEX --key FILE
    operator_handover.py section --previous HEX --new HEX --sequence N --device-id HEX --accepted HEX (--handover HEX | --lost)

`sign` prints one signature. The holder of the new key makes the one for `--accepted`, the holder of the old key the one for `--handover`,
each on their own machine: FILE is a 32-byte private key, read there and copied nowhere. `section` checks them and prints the section;
with `--lost` there is no old key to sign, and the topology key answers by signing the file. Put the section in the device's CAPS.TOM and
sign that with tools/sign/gen_config_sig.py. `--sequence` is above the one of the change before it, 1 for the first.

The signed message is that of `crates/core/crypto/src/key_handover.rs`.
"""
import argparse
import hashlib
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402,F401  (every tools/ module directory on sys.path)
import sigalg  # noqa: E402

CONTEXT = b"AZOS-OPERATOR-KEY-v1"
SEQUENCE_MAX = 0xFFFFFF


def message(a) -> bytes:
    return CONTEXT + a.device_id + hashlib.sha256(a.previous).digest()[:16] + a.new + struct.pack(">Q", a.sequence)


def verifies(public: bytes, signature: bytes, signed: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(signature, signed)
    except (InvalidSignature, ValueError):
        return False
    return True


def hexbytes(n: int):
    def parse(text: str) -> bytes:
        try:
            b = bytes.fromhex(text)
        except ValueError:
            b = b""
        if len(b) != n:
            raise argparse.ArgumentTypeError(f"{2 * n} hex digits expected")
        return b
    return parse


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="what", required=True)
    change = argparse.ArgumentParser(add_help=False)
    change.add_argument("--previous", type=hexbytes(32), required=True, help="the public key the device obeys now")
    change.add_argument("--new", type=hexbytes(32), required=True, help="the public key that replaces it")
    change.add_argument("--sequence", type=int, required=True)
    change.add_argument("--device-id", type=hexbytes(16), required=True, help="the device (device_provision.py --show --id-only)")
    sign = sub.add_parser("sign", parents=[change], help="one holder's signature")
    sign.add_argument("--key", required=True, help="file with the private half of --previous or --new")
    section = sub.add_parser("section", parents=[change], help="the section of CAPS.TOM")
    section.add_argument("--accepted", type=hexbytes(64), required=True, help="the new key's signature")
    how = section.add_mutually_exclusive_group(required=True)
    how.add_argument("--handover", type=hexbytes(64), help="the old key's signature")
    how.add_argument("--lost", action="store_true", help="the old key is lost: the topology key answers")
    a = ap.parse_args()
    if not 1 <= a.sequence <= SEQUENCE_MAX:
        ap.error(f"--sequence must be 1 to {SEQUENCE_MAX}")
    if a.previous == a.new:
        ap.error("--new is the key the device already obeys")
    if a.what == "sign":
        with open(a.key, "rb") as f:
            signer = sigalg.Signer(f.read())
        if signer.public not in (a.previous, a.new):
            ap.error("--key is the private half of neither --previous nor --new")
        print(signer.sign(message(a)).hex())
        return 0
    if not verifies(a.new, a.accepted, message(a)):
        ap.error("--accepted is not the new key's signature of this change")
    if a.handover and not verifies(a.previous, a.handover, message(a)):
        ap.error("--handover is not the old key's signature of this change")
    proof = f'handover = "{a.handover.hex()}"' if a.handover else "lost = true"
    print(f'[operator]\npubkey = "{a.new.hex()}"\nprevious = "{a.previous.hex()}"\nsequence = {a.sequence}\n'
          f'accepted = "{a.accepted.hex()}"\n{proof}')
    return 0


if __name__ == "__main__":
    sys.exit(main())
