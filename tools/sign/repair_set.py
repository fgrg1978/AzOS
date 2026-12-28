#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The signed system set of a recovery medium, SYSTEM.AZU: what it repairs a machine's own disk with (BLK_REPAIR_TARGET).

    python3 tools/sign/repair_set.py --kconfig CFG --kernel RAW --loader EFI --medium FAT-IMAGE [--set FILE]

The kernel takes a set of the very kernel that runs, with the EFI application that carries it:

  --set FILE   a bundle of `sign_ota.py bundle --loader`, signed where the update key is kept. Its signature is the
               device's to judge; that it is of this kernel and this application is checked here;
  a development image for QEMU signs the system of the medium itself, with the TEST key, and says so.

With neither, or on a volume without a signed topology, the medium starts recovery and repairs no disk: it says so and exits 0.
A set that does not fit, or is of another build, stops it (exit 1).
"""

import argparse
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402,F401
import recovery_slot  # noqa: E402
import sigalg  # noqa: E402
import sign_ota  # noqa: E402

NAME = "SYSTEM.AZU"
TOPOLOGY = ("CAPS.TOM", "CAPS.SIG", "SCHED.TOM")
CONFIG = ("CONFIG.INI", "CONFIG.SIG")
HEAD, ENTRY = 32, 52
VALID_S = 3650 * 86400


def on_medium(medium, name):
    """The bytes of `name` in the root of `medium`, None without it."""
    r = subprocess.run(["mcopy", "-i", medium, f"::{name}", "-"], capture_output=True, check=False)
    return r.stdout if r.returncode == 0 else None


def programs(medium):
    r = subprocess.run(["mdir", "-b", "-i", medium, "::"], capture_output=True, text=True, check=True)
    names = (line.strip().removeprefix("::/") for line in r.stdout.splitlines())
    return sorted(n for n in names if n.endswith(".ELF"))


def signed_here(medium, kernel, loader, key):
    """The set of the medium's own system, signed with `key`."""
    version = 1
    parts = [(sign_ota.KIND_KERNEL, "KERN.BIN", kernel), (sign_ota.KIND_KERNEL_SIG, "KERN.SIG", sigalg.rsig(key, kernel, version))]
    parts += [(sign_ota.KIND_TOPOLOGY, n, on_medium(medium, n)) for n in TOPOLOGY]
    parts += [(sign_ota.KIND_CONFIG, n, data) for n in CONFIG if (data := on_medium(medium, n))]
    parts += [(sign_ota.KIND_IMAGE, n, on_medium(medium, n)) for n in programs(medium)]
    parts.append((sign_ota.KIND_LOADER, sign_ota.LOADER_NAME, loader))
    now = int(time.time())
    try:
        return sign_ota.build_bundle(key, 1, version, sign_ota.PLATFORMS["qemu"], parts, now, now + VALID_S)
    except ValueError as e:
        raise recovery_slot.Refused(str(e)) from None


def check(bundle, kernel, loader):
    """Refuse a set the medium's kernel would refuse as another system's."""
    if len(bundle) < HEAD or bundle[:4] != sign_ota.UPDATE_MAGIC:
        raise recovery_slot.Refused("it is not a bundle of `sign_ota.py bundle`")
    count = struct.unpack_from("<H", bundle, 20)[0]
    table = bundle[HEAD:HEAD + count * ENTRY]
    held = {table[i]: table[i + 20:i + ENTRY] for i in range(0, len(table), ENTRY)}
    for kind, data, what in ((sign_ota.KIND_KERNEL, kernel, "kernel"), (sign_ota.KIND_LOADER, loader, "EFI application")):
        if held.get(kind) != hashlib.sha256(data).digest():
            raise recovery_slot.Refused(f"it does not hold this build's {what}")


def main(argv):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--kconfig", type=Path, required=True)
    p.add_argument("--kernel", type=Path, required=True, help="the kernel the application carries")
    p.add_argument("--loader", type=Path, required=True, help="the EFI application")
    p.add_argument("--medium", type=Path, required=True)
    p.add_argument("--set", default="", help="a signed bundle for it")
    a = p.parse_args(argv)
    config = set(a.kconfig.read_text(encoding="utf-8").splitlines())
    recovery_slot.clear(a.medium, (NAME,))
    alone = None
    if "CONFIG_BLK_REPAIR_TARGET=y" not in config:
        alone = "BLK_REPAIR_TARGET is off"
    elif not a.set and not {"CONFIG_BUILD_TYPE_DEV=y", "CONFIG_BOARD_QEMU=y"} <= config:
        alone = "nobody signed a set for it (REPAIR_SET=<bundle of sign_ota.py bundle --loader>)"
    elif not a.set and any(on_medium(a.medium, n) is None for n in (*TOPOLOGY, CONFIG[0])):
        alone = "its volume has no signed topology"
    if alone:
        print(f"[RECOVERY] {a.medium} repairs no disk: {alone}")
        return 0
    try:
        kernel, loader = (recovery_slot.read(f, "no system to repair with") for f in (a.kernel, a.loader))
        if a.set:
            bundle = recovery_slot.read(a.set, "no set")
        else:
            bundle = signed_here(a.medium, kernel, loader, sigalg.signer(recovery_slot.KEYS / "test_priv.bin"))
        check(bundle, kernel, loader)
        recovery_slot.put(a.medium, (bundle,), (NAME,))
    except recovery_slot.Refused as e:
        print(f"[RECOVERY] stop: no set on {a.medium}, so it could repair no disk: {e}", file=sys.stderr)
        return 1
    print(f"[RECOVERY] {a.medium}: {NAME} ({len(bundle)} bytes), {a.set or 'signed with the TEST key: a development image'}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
