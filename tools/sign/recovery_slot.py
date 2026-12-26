#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The recovery slot of an image: KERN_R.BIN and its signature for that role, on the medium a machine boots from.

    python3 tools/sign/recovery_slot.py --kconfig CFG --kernel RAW --medium FAT-IMAGE|DIRECTORY --pub KEY
        --request FILE [--recovery FILE]

A kernel that enforces signatures retires an update key only when a recovery kernel is there and a key that stays has
signed it. So a build with SECURE_BOOT_ENFORCED and BOOT_SLOTS either writes the slot here or stops (exit 1):

  --recovery FILE   FILE and FILE.sig (`make sign-recovery`) go on the medium, if the signature is of that role and of
                    the update key the kernel embeds (--pub; the TEST key in a development image for QEMU);
  a development image for QEMU signs --kernel itself, with the TEST key, and says so;
  any other build leaves --kernel at --request for the holder of the update key to sign, and stops.

Any other configuration writes nothing. What an earlier build put in the slot is taken off first.
"""

import argparse
import hashlib
from pathlib import Path
import struct
import subprocess
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sigalg  # noqa: E402

KEYS = Path(__file__).resolve().parents[1] / "keys"
SLOT = ("KERN_R.BIN", "KERN_R.SIG")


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


def clear(medium):
    for name in SLOT:
        if medium.is_dir():
            (medium / name).unlink(missing_ok=True)
        else:
            subprocess.run(["mdel", "-i", medium, f"::{name}"], capture_output=True, check=False)


def put(medium, files):
    """All of `files` on the medium, or none."""
    for name, data in zip(SLOT, files):
        if medium.is_dir():
            (medium / name).write_bytes(data)
            continue
        subprocess.run(["mcopy", "-o", "-i", medium, "-", f"::{name}"], input=data, capture_output=True, check=False)
        # mcopy cuts a file from its input at a full volume and still exits 0, so the file is read back.
        if subprocess.run(["mcopy", "-i", medium, f"::{name}", "-"], capture_output=True, check=False).stdout != data:
            clear(medium)
            raise Refused(f"{name} ({len(data)} bytes) does not fit on {medium}")


def main(argv):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--kconfig", type=Path, required=True)
    p.add_argument("--kernel", required=True, help="this build's kernel as a loader reads it from a slot")
    p.add_argument("--medium", type=Path, required=True)
    p.add_argument("--pub", required=True, help="the update key the kernel embeds")
    p.add_argument("--request", type=Path, required=True, help="where the kernel to sign is left")
    p.add_argument("--recovery", default="", help="a recovery kernel, its signature beside it as FILE.sig")
    a = p.parse_args(argv)
    config = set(a.kconfig.read_text(encoding="utf-8").splitlines())
    if not {"CONFIG_SECURE_BOOT_ENFORCED=y", "CONFIG_BOOT_SLOTS=y"} <= config:
        return 0
    try:
        if not a.medium.exists():
            raise Refused(f"no medium {a.medium}")
        clear(a.medium)
        image, sig, who = slot_files(a, config)
        put(a.medium, (image, sig))
    except Refused as e:
        print(f"[RECOVERY] stop: no recovery kernel on {a.medium}, so update keys could not be retired on this machine: {e}",
              file=sys.stderr)
        return 1
    print(f"[RECOVERY] {a.medium}: KERN_R.BIN ({len(image)} bytes), {who}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
