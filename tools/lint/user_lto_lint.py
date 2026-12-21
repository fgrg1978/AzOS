#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
"""Check that the Make build graph's ring-3 ELFs have one LTO class each."""

from pathlib import Path
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = Path(azos_tools.ROOT)
TABLE = ROOT / "tools/build/user_lto_class.tsv"
CLASSES = {"drivers-hot", "net-stack", "hmi", "other", "shared"}
KERNELS = {"KERNEL.ELF", "azos-micro.elf", "kernel-x86_64.elf"}


def ring3_elfs():
    with tempfile.TemporaryDirectory() as work:
        plan = subprocess.check_output(
            ["make", "-np", "help", f"AZOS_OUT={work}", f"BUSYBOX_WORK={work}/busybox",
             "KCONFIG_CONFIG=/dev/null", "LX_LINUX_RELEASE=", "BUSYBOX_URL=",
             "BUSYBOX_TAG=", "BUSYBOX_COMMIT="],
            cwd=ROOT, text=True,
        )
    targets = re.findall(rf"^{re.escape(work)}/([^ :%]+\.(?:elf|ELF)):", plan, re.M)
    return {Path(target).name for target in targets} - KERNELS


def errors(table, elfs):
    rows = {}
    for line in table.splitlines():
        if not line or line.startswith("#"):
            continue
        name, sep, group = line.partition("\t")
        if not sep or group not in CLASSES:
            yield f"{name}: invalid LTO class {group!r}"
        if name in rows:
            yield f"{name}: duplicate LTO class"
        rows[name] = group
    for name in sorted(elfs - rows.keys()):
        yield f"{name}: missing LTO class"
    for name in sorted(rows.keys() - elfs):
        yield f"{name}: no ELF in the Make build graph"
    if {name for name, group in rows.items() if group == "shared"} != {"SYSIMG.ELF"}:
        yield "SYSIMG.ELF must be the shared runtime ELF"


if __name__ == "__main__":
    failures = list(errors(TABLE.read_text(), ring3_elfs()))
    for failure in failures:
        print(failure)
    raise SystemExit(bool(failures))
