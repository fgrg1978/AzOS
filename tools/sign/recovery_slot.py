#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The recovery slot of an image: KERN_R.BIN and its signature for that role, on the medium a machine boots from.

    python3 tools/sign/recovery_slot.py --kconfig CFG --kernel RAW --medium FAT-IMAGE|DIRECTORY --pub KEY
        --request FILE [--recovery FILE] [--starts]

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
import sigalg  # noqa: E402

KEYS = Path(azos_tools.TOOLS) / "keys"
SLOT = ("KERN_R.BIN", "KERN_R.SIG")
OTHER_SLOTS = tuple(f"KERN_{s}.{e}" for s in "AB" for e in ("BIN", "SIG", "TPL"))
# Slot A's signed system set (tools/sign/delivered_set.py).
SET_DIR = "PKG/SYS_A"
# What a start wrote: the medium begins as a new volume.
RECORDS = ("BOOTMETA", "BOOTMETA.A", "BOOTMETA.B", "FLOORS.A", "FLOORS.B")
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


def slot_files(a, config):
    """(image, signature, who signed it) for the slot, or why there is none."""
    emulated = {"CONFIG_BUILD_TYPE_DEV=y", "CONFIG_BOARD_QEMU=y"} <= config
    if a.recovery:
        image, sig = read(a.recovery, "no recovery kernel"), read(a.recovery + ".sig", "no signature of the recovery kernel")
        check(read(KEYS / "test_pub.bin" if emulated else a.pub, "no update key to check it with"), image, sig)
        return image, sig, f"{a.recovery}, signed for recovery by the update key"
    image = read(a.kernel, "no kernel")
    if emulated:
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
    a = p.parse_args(argv)
    config = set(a.kconfig.read_text(encoding="utf-8").splitlines())
    if not {"CONFIG_SECURE_BOOT_ENFORCED=y", "CONFIG_BOOT_SLOTS=y"} <= config:
        if a.starts:
            print("[RECOVERY] stop: no recovery medium: it needs SECURE_BOOT_ENFORCED and BOOT_SLOTS", file=sys.stderr)
        return int(a.starts)
    try:
        if not a.medium.exists():
            raise Refused(f"no medium {a.medium}")
        clear(a.medium)
        image, sig, who = slot_files(a, config)
        if a.starts:
            if image != read(a.kernel, "no kernel"):
                raise Refused("the EFI application carries another kernel than the signed one")
            clear(a.medium, OTHER_SLOTS + RECORDS)
            clear_set(a.medium)
            put(a.medium, (STARTS_R,), RECORDS)
        put(a.medium, (image, sig))
    except Refused as e:
        lost = "it starts no recovery" if a.starts else "update keys could not be retired on this machine"
        print(f"[RECOVERY] stop: no recovery kernel on {a.medium}, so {lost}: {e}", file=sys.stderr)
        return 1
    print(f"[RECOVERY] {a.medium}: KERN_R.BIN ({len(image)} bytes), {who}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
