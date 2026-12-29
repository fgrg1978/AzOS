#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The signed system set of the image a build delivers, so that slot A starts with a known epoch.

    python3 tools/sign/delivered_set.py --kconfig CFG --kernel RAW --medium FAT-IMAGE --pub KEY --request DIR
        [--epoch N] [--set FILE]

A kernel that enforces signatures starts a slot of unknown epoch only over an epoch floor of 0. So the image carries its own
system where an update would leave it: the parts in PKG/SYS_A, the signed manifest last as UPDATE.MAN, and its epoch as
`sec_epoch_a` in the record of the new volume. The start verifies them as it does an update's.

  --set FILE   a bundle of `make sign-update`, signed where the update key is kept, of exactly this medium's system;
  a development image whose loader reads its slot signs the medium's own system, with the TEST key, and says so.

With neither, the files to sign are left at --request and the image carries no set, as one that enforces nothing: it says so and
exits 0. A set that does not fit, or is not of this system, stops the build (exit 1). A volume that was started keeps what it has.
"""

import argparse
import os
from pathlib import Path
import struct
import subprocess
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402,F401
import recovery_slot  # noqa: E402
from recovery_slot import Refused  # noqa: E402
import repair_set  # noqa: E402
from repair_set import on_medium  # noqa: E402
import sigalg  # noqa: E402
import sign_ota  # noqa: E402

RECORD, STARTED = "BOOTMETA", ("BOOTMETA.A", "BOOTMETA.B")
MARKER = "UPDATE.MAN"
EPOCH = b"sec_epoch_a="


def new_record(medium):
    """The record of a volume nothing was started from, without the epoch of a set; None for any other volume."""
    record = on_medium(medium, RECORD)
    if record is None or b"factory=1" not in record.splitlines() or any(on_medium(medium, n) is not None for n in STARTED):
        return None
    return b"".join(line for line in record.splitlines(keepends=True) if not line.startswith(EPOCH))


def clear(medium, record):
    """Take the set of an earlier build off: first the epoch that names it."""
    if on_medium(medium, RECORD) != record:
        recovery_slot.put(medium, (record,), (RECORD,))
    recovery_slot.clear_set(medium)


def put(medium, record, manifest, parts, epoch):
    """The set on the medium, or none of it. The epoch goes last: with it the start asks for all the rest."""
    try:
        for folder in ("PKG", recovery_slot.SET_DIR):
            subprocess.run(["mmd", "-D", "s", "-i", medium, f"::{folder}"], capture_output=True, check=False)
        for name, data in (*((name, data) for _, name, data in parts), (MARKER, manifest)):
            recovery_slot.put(medium, (data,), (f"{recovery_slot.SET_DIR}/{name}",))
        recovery_slot.put(medium, (record + EPOCH + b"%d\n" % epoch,), (RECORD,))
    except Refused:
        clear(medium, record)
        raise


def system_of(medium, kernel):
    """{name: bytes} of the parts a set of this medium's system has, its kernel's signature aside."""
    files = {n: on_medium(medium, n) for n in (*repair_set.TOPOLOGY, *repair_set.CONFIG, *repair_set.programs(medium))}
    return {"KERN.BIN": kernel, **{n: data for n, data in files.items() if data is not None}}


def check(bundle, public, platform, system):
    """(manifest, parts, epoch) of a bundle the start will take for this system."""
    parts, end = repair_set.parts_of(bundle)
    alg, key_len, sig_len = sigalg.info()
    if struct.unpack_from("<H", bundle, 6)[0] != alg or struct.unpack_from("<H", bundle, 22)[0] != sig_len:
        raise Refused("its signature is of another algorithm")
    if len(public) != key_len or not any(public):
        raise Refused("the update key of this build is not a key")
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(bundle[end - sig_len:end], sign_ota.UPDATE_DOMAIN + bundle[:end - sig_len])
    except InvalidSignature:
        raise Refused("the update key this kernel trusts did not sign it") from None
    if bundle[16] != platform:
        raise Refused("it is for another platform")
    held = {name: data for _, name, data in parts if name != "KERN.SIG"}
    if other := sorted(n for n in held.keys() | system.keys() if held.get(n) != system.get(n)):
        raise Refused(f"it is not of this system: {' '.join(other)}")
    return bundle[:end], parts, struct.unpack_from("<I", bundle, 8)[0]


def leave_to_sign(request, system):
    request.mkdir(parents=True, exist_ok=True)
    for old in request.iterdir():
        old.unlink()
    for name, data in system.items():
        (request / name).write_bytes(data)


def main(argv):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--kconfig", type=Path, required=True)
    p.add_argument("--kernel", type=Path, required=True, help="this build's kernel as a loader reads it from a slot")
    p.add_argument("--medium", type=Path, required=True)
    p.add_argument("--pub", required=True, help="the update key the kernel embeds")
    p.add_argument("--request", type=Path, required=True, help="where the system to sign is left")
    p.add_argument("--epoch", type=int, default=1, help="the epoch of the set a development image signs itself")
    p.add_argument("--set", default="", help="a signed bundle of this system")
    a = p.parse_args(argv)
    lines = a.kconfig.read_text(encoding="utf-8").splitlines()
    config = set(lines)
    platform = next((int(v) for k, _, v in (line.partition("=") for line in lines) if k == "CONFIG_OTA_PLATFORM"), 0)
    emulated = {"CONFIG_BUILD_TYPE_DEV=y", "CONFIG_BOARD_QEMU=y"} <= config
    try:
        record = new_record(a.medium)
        if record is not None:
            clear(a.medium, record)
        alone = None
        if not {"CONFIG_SECURE_BOOT_ENFORCED=y", "CONFIG_BOOT_SLOTS=y"} <= config:
            alone = "it enforces no signatures (SECURE_BOOT_ENFORCED with BOOT_SLOTS)"
        elif record is None:
            alone = "it is not a new volume"
        elif any(on_medium(a.medium, n) is None for n in (*repair_set.TOPOLOGY, repair_set.CONFIG[0])):
            alone = "it has no signed topology"
        elif emulated and "CONFIG_X86_BOOT_EFI=y" not in config:
            alone = "QEMU starts its kernel without a slot, and slot A holds a stand-in"
        if alone and a.set:
            raise Refused(alone)
        if not alone:
            kernel = recovery_slot.read(a.kernel, "no kernel")
            system = system_of(a.medium, kernel)
            if not a.set and not emulated:
                leave_to_sign(a.request, system)
                alone = (f"nobody signed one. Where the update key is kept: make sign-update FROM={a.request} VERSION=<n> EPOCH=<n> "
                         "UPDATE_KEY=<file>; then this build again with SYSTEM_SET=<the bundle>")
        if alone:
            print(f"[SET] {a.medium} carries no signed system set: {alone}")
            return 0
        if a.set:
            bundle, public = recovery_slot.read(a.set, "no set"), recovery_slot.read(
                recovery_slot.KEYS / "test_pub.bin" if emulated else a.pub, "no update key to check it with")
        else:
            key = sigalg.signer(recovery_slot.KEYS / "test_priv.bin")
            bundle, public = repair_set.signed_here(a.medium, kernel, None, key, a.epoch), key.public
        manifest, parts, epoch = check(bundle, public, platform, system)
        top = sign_ota.floor_max() if sign_ota.floor_in_tpm(a.kconfig) else 0xFFFF_FFFF
        if not 1 <= epoch <= top:
            raise Refused(f"its epoch is {epoch}, and a set of this build has one from 1 to {top}")
        if a.set:
            recovery_slot.put(a.medium, (kernel, next(data for _, name, data in parts if name == "KERN.SIG")), recovery_slot.OTHER_SLOTS[:2])
        elif on_medium(a.medium, "KERN_A.BIN") != kernel:
            raise Refused("slot A holds another kernel")
        put(a.medium, record, manifest, parts, epoch)
    except Refused as e:
        print(f"[SET] stop: no signed system set on {a.medium}, so a machine with an epoch floor would not start it: {e}", file=sys.stderr)
        return 1
    print(f"[SET] {a.medium}: slot A's system, epoch {epoch}, {len(parts)} parts, "
          f"{a.set or 'signed with the TEST key: a development image'}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
