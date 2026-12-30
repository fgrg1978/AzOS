#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The recovery slot of an image: KERN_R.BIN and its signature for that role, on the medium a machine boots from.

    python3 tools/sign/recovery_slot.py --kconfig CFG --kernel RAW --medium FAT-IMAGE|DIRECTORY --pub KEY
        --request FILE [--recovery FILE] [--starts [--records FILE --root KEY [--module KEY]]]

A kernel that enforces signatures retires an update key only when a recovery kernel is there and a key that stays has
signed it. So a build with SECURE_BOOT_ENFORCED and BOOT_SLOTS either writes the slot here or stops (exit 1):

  --recovery FILE   FILE and FILE.sig (`make sign-recovery`) go on the medium, if the signature is of that role and of
                    the update key the kernel embeds (--pub; the TEST key in a development image for QEMU);
  a development image for QEMU signs --kernel itself, with the TEST key, and says so;
  any other build leaves --kernel at --request for the holder of the update key to sign, and stops.

Any other configuration writes nothing. What an earlier build put in the slot is taken off first.

With --starts the medium is one a person starts recovery from (`make recovery-medium`): it holds the recovery slot, no
other one, and a new boot record that names it. A kernel knows its slot by content, so the slot has to hold --kernel, the
one the EFI application carries; and a build that enforces no signatures has no recovery role, so it gets no such medium.

  --records FILE    the records of update key changes (a whole KEYSET.A of a machine, or the records of keyset_record.py one
                    after the other), for a build with KEY_ROTATION. Both mirrors of the medium get them. They are followed
                    here as the device does, from the update key, --module and --root: the recovery kernel has to be signed
                    by a key they leave. A machine that counts more records than its medium has does not start from it, and
                    a disk is only repaired with all of its own.
"""

import argparse
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import keyset_record as ks  # noqa: E402
import sigalg  # noqa: E402

KEYS = Path(azos_tools.TOOLS) / "keys"
SLOT = ("KERN_R.BIN", "KERN_R.SIG")
OTHER_SLOTS = tuple(f"KERN_{s}.{e}" for s in "AB" for e in ("BIN", "SIG", "TPL"))
# Slot A's signed system set (tools/sign/delivered_set.py).
SET_DIR = "PKG/SYS_A"
# What a start wrote: the medium begins as a new volume.
RECORDS = ("BOOTMETA", "BOOTMETA.A", "BOOTMETA.B", "FLOORS.A", "FLOORS.B", "KEYSET.A", "KEYSET.B")
KEY_RECORDS = RECORDS[-2:]
# What a mirror holds (crates/core/ota/src/trust.rs, CHAIN_MAX).
KEY_RECORDS_MAX = 24 * 180
STARTS_R = b"format=1\nfactory=1\nactive_slot=r\nboot_count=0\nlast_good=r\nfw_version_a=0\nfw_version_b=0\n"


class Refused(Exception):
    """Why the medium gets no recovery slot."""


def signed_by(public, image, sig, kind):
    """Does `sig` hold over `image` as `kind`, under the raw key `public`?"""
    fw_version = struct.unpack_from("<I", sig, 44)[0]
    message = sigalg.manifest_message(kind, sigalg.info()[0], fw_version, len(image), hashlib.sha256(image).digest())
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(sig[sigalg.RSIG_FIXED_LEN:], message)
    except InvalidSignature:
        return False
    return True


def check(public, image, sig):
    """Refuse what the device would refuse in its recovery slot (`ota_sidecar_verdict`)."""
    alg, key_len, sig_len = sigalg.info()
    if len(public) != key_len or not any(public):
        raise Refused("the update key of this build is not a key")
    if len(sig) != sigalg.RSIG_FIXED_LEN + sig_len or sig[:8] != sigalg.RSIG_MAGIC + struct.pack("<HH", alg, sig_len):
        raise Refused("its signature file is not one of `make sign-recovery`")
    if sig[8:40] != sigalg.key_id(alg, public):
        raise Refused("another key signed it, not the update key this kernel trusts")
    if signed_by(public, image, sig, "kernel"):
        raise Refused("it is signed as an ordinary kernel, not for the recovery slot")
    if struct.unpack_from("<I", sig, 40)[0] != len(image) or not signed_by(public, image, sig, "recovery"):
        raise Refused("its signature is of another image")


def read(path, what):
    try:
        return Path(path).read_bytes()
    except OSError as e:
        raise Refused(f"{what}: {e.strerror}: {path}") from None


def emulated(config):
    """Is it a development image for QEMU? Its update key is the TEST key."""
    return {"CONFIG_BUILD_TYPE_DEV=y", "CONFIG_BOARD_QEMU=y"} <= config


def one_record(rec, seq, prevs, root):
    """(operation, role, epoch, operand) of record `seq`, which the root signed after one of `prevs`."""
    alg, key_len, sig_len = sigalg.info()
    if len(rec) < ks.FIXED_LEN or rec[:8] != ks.MAGIC + struct.pack("<HH", alg, sig_len):
        raise Refused(f"key record {seq} is cut, or none")
    number, op, role, form, epoch = struct.unpack_from("<IBBHI", rec, 40)
    end = ks.FIXED_LEN + (0 if op == ks.OPS["raise"] else key_len)
    if form != ks.FORMAT or op not in ks.OPS.values() or role not in ks.ROLES.values() or len(rec) < end + sig_len:
        raise Refused(f"key record {seq} is cut, or none")
    if number != seq or rec[52:ks.FIXED_LEN] not in prevs:
        raise Refused(f"key record {seq} does not follow " + ("the one before it" if seq > 1 else "the keys of this build"))
    try:
        Ed25519PublicKey.from_public_bytes(root).verify(rec[end:end + sig_len], ks.DOMAIN + rec[:end])
    except (InvalidSignature, ValueError):
        raise Refused(f"key record {seq} is not signed by the root key of this build") from None
    return op, role, epoch, rec[ks.FIXED_LEN:end]


def keys_after(records, update, modules, root, room):
    """The update keys that `records` leave, followed as `KeySet::apply` does in a set with `room` keys; or the record it stops at.
    `modules`: what the build may embed as its module key."""
    alg, _, sig_len = sigalg.info()
    # Which of them it is, the first record says.
    start = {ks.genesis(alg, update, m, root): m for m in (ks.NO_KEY, *modules)}
    keys, floors, prevs, at, seq = {update: (0, 0, True)}, [0, 0], set(start), 0, 0
    while at < len(records):
        seq += 1
        op, role, epoch, operand = one_record(records[at:], seq, prevs, root)
        module = start[records[52:ks.FIXED_LEN]]
        if seq == 1 and module != ks.NO_KEY:
            keys[module] = (1, 0, True)
        good = epoch > floors[role]
        if op in (ks.OPS["rotate"], ks.OPS["raise"]):
            floors[role] = epoch
            keys = {k: v for k, v in keys.items() if v[0] != role or v[1] >= epoch}
        if op == ks.OPS["add"]:
            good = epoch >= floors[role]
        if op in (ks.OPS["add"], ks.OPS["rotate"]):
            good = good and ks.usable_key(operand) and operand not in keys and len(keys) < room
            keys[operand] = (role, epoch, True)
        if op == ks.OPS["revoke"]:
            # The key keeps its place until the floor is above its epoch.
            gone = [k for k, v in keys.items() if sigalg.key_id(alg, k) == operand and v[::2] == (role, True)]
            good = epoch == 0 and bool(gone)
            keys.update((k, (role, keys[k][1], False)) for k in gone)
        signers = [k for k, v in keys.items() if v[::2] == (0, True)]
        if not good or not signers:
            raise Refused(f"key record {seq} is one the device refuses")
        end = at + ks.FIXED_LEN + len(operand) + sig_len
        prevs, at = {hashlib.sha256(records[at:end]).digest()}, end
    return signers


def key_records(a, config):
    """The records for the medium, and the update keys its recovery kernel may be signed by."""
    if not (a.records or a.recovery or emulated(config)):
        return b"", []
    update = read(KEYS / "test_pub.bin" if emulated(config) else a.pub, "no update key to check it with")
    if not a.records:
        return b"", [update]
    if "CONFIG_KEY_ROTATION=y" not in config:
        raise Refused("this build follows no key records (KEY_ROTATION)")
    records, root = read(a.records, "no key records"), read(a.root, "no root key to check the key records with")
    if not 0 < len(records) <= KEY_RECORDS_MAX:
        raise Refused(f"{len(records)} bytes of key records: a machine keeps 1 to {KEY_RECORDS_MAX}")
    named = [a.module] if a.module else [KEYS / "module_pub.bin", KEYS / "test_module_pub.bin"]
    modules = [Path(m).read_bytes() for m in named if Path(m).is_file()]
    room = next(int(line.split("=")[1]) for line in config if line.startswith("CONFIG_KEY_SET_MAX="))
    return records, keys_after(records, update, [m for m in modules if m != update], root, room)


def slot_files(a, config, keys):
    """(image, signature, who signed it) for the slot, or why there is none. `keys`: the update keys that may sign it."""
    if a.recovery:
        image, sig = read(a.recovery, "no recovery kernel"), read(a.recovery + ".sig", "no signature of the recovery kernel")
        check(next((k for k in keys if sig[8:40] == sigalg.key_id(sigalg.info()[0], k)), keys[0]), image, sig)
        return image, sig, f"{a.recovery}, signed for recovery by the update key"
    image = read(a.kernel, "no kernel")
    if emulated(config):
        if sigalg.signer(KEYS / "test_priv.bin").public not in keys:
            raise Refused("its key records retired the TEST key, which signs a development image: bring RECOVERY_KERNEL")
        return image, sigalg.rsig(sigalg.signer(KEYS / "test_priv.bin"), image, 1, "recovery"), "signed with the TEST key: a development image"
    a.request.parent.mkdir(parents=True, exist_ok=True)
    a.request.write_bytes(image)
    raise Refused(f"nobody signed one. Where the update key is kept: make sign-recovery KERNEL={a.request} VERSION=<n> "
                  f"UPDATE_KEY=<file>; then this build again with RECOVERY_KERNEL={a.request}")


def clear(medium, names=SLOT):
    for name in names:
        if medium.is_dir():
            (medium / name).unlink(missing_ok=True)
        else:
            subprocess.run(["mdel", "-i", medium, f"::{name}"], capture_output=True, check=False)


def clear_set(medium):
    subprocess.run(["mdeltree", "-i", medium, f"::{SET_DIR}"], capture_output=True, check=False)


def put(medium, files, names=SLOT):
    """All of `files` on the medium, or none."""
    for name, data in zip(names, files):
        if medium.is_dir():
            (medium / name).write_bytes(data)
            continue
        subprocess.run(["mcopy", "-o", "-i", medium, "-", f"::{name}"], input=data, capture_output=True, check=False)
        # mcopy cuts a file from its input at a full volume and still exits 0, so the file is read back.
        if subprocess.run(["mcopy", "-i", medium, f"::{name}", "-"], capture_output=True, check=False).stdout != data:
            clear(medium, names)
            raise Refused(f"{name} ({len(data)} bytes) does not fit on {medium}")


def main(argv):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--kconfig", type=Path, required=True)
    p.add_argument("--kernel", required=True, help="this build's kernel as a loader reads it from a slot")
    p.add_argument("--medium", type=Path, required=True)
    p.add_argument("--pub", required=True, help="the update key the kernel embeds")
    p.add_argument("--request", type=Path, required=True, help="where the kernel to sign is left")
    p.add_argument("--recovery", default="", help="a recovery kernel, its signature beside it as FILE.sig")
    p.add_argument("--starts", action="store_true", help="the medium starts this slot and holds no other")
    p.add_argument("--records", default="", help="with --starts: the records of update key changes")
    p.add_argument("--root", default=str(KEYS / "root_pub.bin"), help="the root key the kernel embeds, which signed them")
    p.add_argument("--module", default="", help="the module key the kernel embeds")
    a = p.parse_args(argv)
    if a.records and not a.starts:
        p.error("--records are for a medium that starts recovery (--starts)")
    config = set(a.kconfig.read_text(encoding="utf-8").splitlines())
    if not {"CONFIG_SECURE_BOOT_ENFORCED=y", "CONFIG_BOOT_SLOTS=y"} <= config:
        if a.starts:
            print("[RECOVERY] stop: no recovery medium: it needs SECURE_BOOT_ENFORCED and BOOT_SLOTS", file=sys.stderr)
        return int(a.starts)
    try:
        if not a.medium.exists():
            raise Refused(f"no medium {a.medium}")
        clear(a.medium)
        records, keys = key_records(a, config)
        image, sig, who = slot_files(a, config, keys)
        if a.starts:
            if image != read(a.kernel, "no kernel"):
                raise Refused("the EFI application carries another kernel than the signed one")
            clear(a.medium, OTHER_SLOTS + RECORDS)
            clear_set(a.medium)
            put(a.medium, (STARTS_R,), RECORDS)
            if records:
                put(a.medium, (records, records), KEY_RECORDS)
        put(a.medium, (image, sig))
    except Refused as e:
        lost = "it starts no recovery" if a.starts else "update keys could not be retired on this machine"
        print(f"[RECOVERY] stop: no recovery kernel on {a.medium}, so {lost}: {e}", file=sys.stderr)
        return 1
    print(f"[RECOVERY] {a.medium}: KERN_R.BIN ({len(image)} bytes), {who}")
    if a.starts and "CONFIG_KEY_ROTATION=y" in config:
        print(f"[RECOVERY] {a.medium}: {len(records)} bytes of key records" if records else
              f"[RECOVERY] {a.medium} has no key records: a machine whose update keys were ever changed does not start from it "
              "(KEY_RECORDS=<its newest KEYSET.A>)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
