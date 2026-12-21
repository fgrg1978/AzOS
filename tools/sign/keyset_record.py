#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""keyset_record.py: sign a record that changes the device's key set (Kconfig
KEY_ROTATION), the other half of `crates/core/crypto/src/keyset.rs`.

`--role module` changes the module keys (native .az modules) in place of the
update keys (the default): each role has its own floor, and a record retires
no key of the other.

    keyset_record.py add    --root-priv P --seq N LINK --key PUB --epoch E --out F
    keyset_record.py rotate --root-priv P --seq N LINK --key PUB --epoch E --out F
    keyset_record.py revoke --root-priv P --seq N LINK --key PUB            --out F
    keyset_record.py raise  --root-priv P --seq N LINK --epoch E            --out F
    keyset_record.py genesis --anchor-key PUB --module-key PUB|none --root-pub PUB
    keyset_record.py --self-test

LINK says which record this one follows, whose hash it signs (`prev`): `--prev-record F`
is the previous record's file; for the first record (`--seq 1`) `--anchor-key PUB` is the
update public key the device embeds and `--module-key PUB` its module public key, or
`--module-key none` for a device that embeds none (the record then binds the genesis
value of the two keys and the root). Name `none` too for a module key the device's set
holds no room for (KEY_SET_MAX 1) or one equal to the update key: the device hashes the
module key its set holds. `genesis` prints the first eight bytes of the value, as the
device's `[KEYS] ... genesis` boot line does.

`--root-priv` is the raw seed of the ROOT key, the one the device embeds as its
root public key (ROOT_PUBKEY_PATH, tools/keys/root_pub.bin): it signs records and
nothing else, and is kept offline, apart from the update key. `--seq` is the last record's number plus one (the device's
`ota keys` prints it); `--key` is the raw public key file of the key added or
revoked. The record file goes to the device (`ota keys apply <path>` on the
recovery console), which writes the chain and the record whole to whichever of
/KEYSET.A and /KEYSET.B it is not running on. ROTATE retires every key
below its epoch: re-sign the recovery slot first (see
Documentation/design/key-rotation.md). Try it with tools/keys/test_root_priv.bin (tools/sign/gen_test_key.py);
a production root is made and kept by its owner, never in this tree.
"""

import argparse
import hashlib
import struct
import os
import sys
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import sigalg  # noqa: E402
from sign_ota import floor_in_tpm, floor_max  # noqa: E402

MAGIC = b"KSET"
FIXED_LEN = 84
DOMAIN = b"azos-kset-v1\0\0\0\0"
GENESIS_DOMAIN = b"azos-kset-gen-v1"
FORMAT = 1
NO_KEY = bytes(32)
OPS = {"add": 1, "rotate": 2, "revoke": 3, "raise": 4}
ROLES = {"update": 0, "module": 1}


def genesis(alg_id: int, anchor: bytes, module: bytes, root: bytes) -> bytes:
    """`keyset::genesis`: the `prev` of the first record; `module` is all zero for none."""
    return hashlib.sha256(GENESIS_DOMAIN + struct.pack("<H", alg_id) + anchor + module + root).digest()


def usable_key(key: bytes) -> bool:
    """Match dalek's decompression and small-order check on public input."""
    p = 2**255 - 19
    d = -121665 * pow(121666, -1, p) % p
    y = (int.from_bytes(key, "little") % 2**255) % p
    yy = y * y % p
    denominator = (1 + d * yy) % p
    if denominator == 0:
        return False
    xx = (yy - 1) * pow(denominator, -1, p) % p
    # For a point of order dividing eight, y or x is zero, or doubling
    # gives y = 0 (the numerator of the doubled y is x² + y²).
    return y != 0 and (xx + yy) % p != 0 and pow(xx, (p - 1) // 2, p) == 1


def record(signer: "sigalg.Signer", seq: int, op: str, epoch: int, operand: bytes, prev: bytes, role: str = "update") -> bytes:
    """One signed record, `keyset::Record`'s layout byte for byte; `prev` is the hash of the
    record before it (SHA-256 of its bytes) or the genesis value."""
    alg_id, key_len, sig_len = sigalg.info(signer.alg)
    want = {"add": key_len, "rotate": key_len, "revoke": 32, "raise": 0}[op]
    assert len(operand) == want, f"{op}: operand of {len(operand)} bytes, want {want}"
    if op in ("add", "rotate") and not usable_key(operand):
        raise ValueError(f"{op}: unusable Ed25519 public key")
    head = (MAGIC + struct.pack("<HH", alg_id, sig_len) + sigalg.key_id(alg_id, signer.public)
            + struct.pack("<IBBHI", seq, OPS[op], ROLES[role], FORMAT, epoch) + prev)
    assert len(head) == FIXED_LEN
    body = head + operand
    sig = signer.sign(DOMAIN + body)
    assert len(sig) == sig_len
    return body + sig


def _read_pub(path: str) -> bytes:
    b = Path(path).read_bytes()
    if len(b) != 32:
        sys.exit(f"error: {path} is {len(b)} bytes, want 32 (a raw Ed25519 public key)")
    return b


def self_test() -> int:
    fixtures = Path(azos_tools.ROOT) / "tests/host/crypto-tests/fixtures"
    a, b = sigalg.Signer(bytes([0x52]) * 32), sigalg.Signer(bytes([0x42]) * 32)
    want = bytes.fromhex((fixtures / "keyset_record.hex").read_text().strip())
    anchor = sigalg.Signer(bytes([0x41]) * 32).public
    module = sigalg.Signer(bytes([0x4d]) * 32).public
    first = genesis(sigalg.info(a.alg)[0], anchor, NO_KEY, a.public)
    got = record(a, 1, "add", 1, b.public, first)
    fails = []
    for bad in (bytes([2]) + bytes(31), bytes(32), bytes([1]) + bytes(31)):
        try:
            record(a, 1, "rotate", 1, bad, first)
            fails.append("signed a rotation to an unusable point")
        except ValueError:
            pass
    if got != want:
        fails.append("the ADD record differs from the fixture the device's tests read")
    with_module = record(a, 1, "add", 1, b.public, genesis(1, anchor, module, a.public))
    if with_module != bytes.fromhex((fixtures / "keyset_record_module.hex").read_text().strip()):
        fails.append("the ADD record for a device with a module key differs from its fixture")
    if with_module == got:
        fails.append("the genesis value does not depend on the module key")
    link = hashlib.sha256(got).digest()
    for op, epoch, operand, n in (("rotate", 2, b.public, 180), ("revoke", 0, sigalg.key_id(1, b.public), 180), ("raise", 3, b"", 148)):
        r = record(a, 2, op, epoch, operand, link)
        if len(r) != n or r[:4] != MAGIC or r[44] != OPS[op] or r[52:84] != link:
            fails.append(f"{op}: wrong length, head or link ({len(r)} bytes)")
    if record(a, 1, "add", 1, b.public, first, role="module")[45] != 1:
        fails.append("the module role is not byte 45")
    if record(a, 1, "add", 1, b.public, genesis(1, b.public, NO_KEY, a.public)) == want:
        fails.append("the genesis value does not depend on the embedded key")
    if fails:
        print("keyset_record self-test FAILED:\n  " + "\n  ".join(fails))
        return 1
    print("keyset_record self-test ok")
    return 0


def _module(path: str, anchor: bytes) -> bytes:
    module = NO_KEY if path == "none" else _read_pub(path)
    if module != NO_KEY and not usable_key(module):
        sys.exit("error: the device cannot hold this module key; name 'none'")
    if module == anchor:
        sys.exit("error: the module key has the update key's bytes; the device holds none: name 'none'")
    return module


def print_genesis(argv: list) -> int:
    p = argparse.ArgumentParser(prog="keyset_record.py genesis")
    p.add_argument("--anchor-key", required=True)
    p.add_argument("--module-key", required=True, help="a file, or 'none'")
    p.add_argument("--root-pub", required=True)
    a = p.parse_args(argv)
    anchor = _read_pub(a.anchor_key)
    print(genesis(1, anchor, _module(a.module_key, anchor), _read_pub(a.root_pub)).hex()[:16])
    return 0


def main() -> int:
    if sys.argv[1:] == ["--self-test"]:
        return self_test()
    if sys.argv[1:2] == ["genesis"]:
        return print_genesis(sys.argv[2:])
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("op", choices=sorted(OPS))
    p.add_argument("--root-priv", required=True, help="raw seed of the root key")
    p.add_argument("--seq", type=int, required=True, help="the last record's number plus one")
    p.add_argument("--key", help="public key file: the key added, or revoked")
    p.add_argument("--epoch", type=int, default=0, help="add: the key's epoch; rotate, raise: the new floor")
    p.add_argument("--prev-record", help="file of the record this one follows (seq 2 and up)")
    p.add_argument("--anchor-key", help="the embedded update public key (the first record, seq 1)")
    p.add_argument("--module-key", help="the embedded module public key, or 'none' (the first record, seq 1)")
    p.add_argument("--role", choices=sorted(ROLES), default="update", help="whose keys the record changes")
    p.add_argument("--out", required=True)
    p.add_argument("--kconfig", type=Path,
                   default=Path(os.environ.get("KCONFIG_CONFIG") or Path(azos_tools.ROOT) / ".config"),
                   help="the .config of the devices (default: $KCONFIG_CONFIG, then .config)")
    a = p.parse_args()
    signer = sigalg.signer(Path(a.root_priv))
    alg_id = sigalg.info(signer.alg)[0]
    if a.op in ("add", "rotate", "revoke") and not a.key:
        p.error(f"{a.op} needs --key")
    if a.op in ("rotate", "raise") and a.epoch < 1:
        p.error(f"{a.op} needs --epoch above the current floor")
    if floor_in_tpm(a.kconfig) and max(a.epoch, a.seq) > floor_max():
        p.error(f"--epoch and --seq must be at most {floor_max()}, what the TPM key floors "
                f"(OTA_FLOOR_TPM_NV in {a.kconfig}) hold: the device would refuse the record")
    if a.seq == 1:
        if not a.anchor_key or not a.module_key or a.prev_record:
            p.error("the first record (--seq 1) needs --anchor-key, --module-key (a file or 'none') and no --prev-record")
        anchor = _read_pub(a.anchor_key)
        prev = genesis(alg_id, anchor, _module(a.module_key, anchor), signer.public)
    else:
        if not a.prev_record or a.anchor_key or a.module_key:
            p.error("a later record needs --prev-record (the file of record seq-1) and no --anchor-key or --module-key")
        prev = hashlib.sha256(Path(a.prev_record).read_bytes()).digest()
    operand = {"add": lambda: _read_pub(a.key), "rotate": lambda: _read_pub(a.key),
               "revoke": lambda: sigalg.key_id(alg_id, _read_pub(a.key)), "raise": lambda: b""}[a.op]()
    try:
        signed = record(signer, a.seq, a.op, 0 if a.op == "revoke" else a.epoch, operand, prev, a.role)
    except ValueError as e:
        p.error(str(e))
    Path(a.out).write_bytes(signed)
    print(f"{a.out}: {a.op} record {a.seq} of the {a.role} keys, signed by {hashlib.sha256(signer.public).hexdigest()[:8]}...")
    return 0


if __name__ == "__main__":
    sys.exit(main())
