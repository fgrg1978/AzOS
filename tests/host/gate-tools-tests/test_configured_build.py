#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Check the configured system's make plan on every ISA."""

import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

REPO = Path(__file__).resolve().parents[3]
ISAS = ("riscv64", "aarch64", "x86_64")
FAILS = []


def check(cond, what):
    print(("PASS " if cond else "FAIL ") + what)
    if not cond:
        FAILS.append(what)


def make(args, out):
    env = dict(os.environ, AZOS_OUT=out, CARGO_NET_OFFLINE="true")
    return subprocess.run(["make", *args], cwd=REPO, env=env, capture_output=True, text=True)


def configured_build(tmp):
    cfg = os.path.join(tmp, "system.config")
    cases = (
        ("riscv64", "disk-system", "qemu-dev.config", 4096, "logd.elf"),
        ("aarch64", "disk-aarch64-16k-system", "aarch64-16k.config", 16384, "aarch64-16k/logd.elf"),
        ("x86_64", "disk-x86_64-system", "x86_64.config", 4096, "x86_64/logd.elf"),
    )
    for isa, volume, expanded, page, image in cases:
        out = os.path.join(tmp, isa)
        busybox_work = os.path.join(out, "busybox")
        # Recursive make enters BusyBox's source directory even under -n.
        for candidate in ISAS:
            src = os.path.join(busybox_work, candidate, "src")
            os.makedirs(src)
            with open(os.path.join(src, "Makefile"), "w") as f:
                f.write("allnoconfig oldconfig busybox: ;\n")
        for busybox in ((False, True) if isa == "riscv64" else (True,)):
            with open(cfg, "w") as f:
                f.write(f"CONFIG_ARCH_{isa.upper()}=y\nCONFIG_USERSPACE_LOGD=y\n")
                if isa == "aarch64":
                    f.write("CONFIG_AARCH64_PAGE_16K=y\nCONFIG_PAGE_SHIFT=14\n")
                if busybox:
                    f.write("CONFIG_BUSYBOX=y\n")
            other = next(i for i in ISAS if i != isa)
            r = make(["-n", f"ARCH={other}", f"KCONFIG_CONFIG={cfg}",
                      f"BUSYBOX_WORK={busybox_work}", "build"], out)
            check(r.returncode == 0, f"{isa}: make build plan (BusyBox {busybox})" +
                  (f"\n{r.stderr.strip()}" if r.returncode else ""))
            plan = r.stdout
            suffix = "-busybox" if busybox else ""
            disk = f"{out}/build/{volume}{suffix}.img"
            kernels = re.findall(r"--no-print-directory kernel-(\w+) (\S+)", plan)
            check(kernels == [(isa, disk)],
                  f"{isa}: configured kernel and system volume (BusyBox {busybox}, ARCH={other})")
            sdk = re.findall(r"sdk_build\.py --isa (\S+) --kconfig (\S+) --page-size (\d+)", plan)
            check(sdk == [(isa, f"{out}/build/{expanded}", str(page))]
                  and 0 <= plan.find("sdk_build.py") < plan.find("--no-print-directory kernel-"),
                  f"{isa}: configured native Rust std (BusyBox {busybox})")
            copied = re.findall(r"^mcopy -i \S+ (\S+) ::LOGD\.ELF", plan, re.M)
            check(copied == [f"{out}/build/{image}"] and "::WHY.ELF" not in plan,
                  f"{isa}: enabled LOGD on volume (BusyBox {busybox})")
            busybox_isas = re.findall(r"^.*busybox-one ISA=(\w+)$", plan, re.M)
            check(busybox_isas == ([isa] if busybox else []),
                  f"{isa}: BusyBox build selection (BusyBox {busybox})")
            if busybox:
                offer = plan.find("busybox-source-offer thirdparty-hashes")
                check(0 <= offer < plan.find("--no-print-directory kernel-") and "::BUSYBOX.ELF" in plan,
                      f"{isa}: BusyBox offer and digests before kernel, copy on volume")

    alias_out = os.path.join(tmp, "alias")
    args = ["-n", f"KCONFIG_CONFIG={cfg}", f"BUSYBOX_WORK={alias_out}/busybox"]
    for isa in ("riscv64", "aarch64"):
        r = make([*args, isa], os.path.join(tmp, "retired"))
        check(r.returncode == 2 and "No rule to make target" in r.stderr and isa in r.stderr,
              f"{isa}: bare kernel target retired")
    alias = make([*args, "x86_64"], alias_out)
    kernel = make([*args, "kernel-x86_64"], alias_out)
    check(alias.returncode == kernel.returncode == 0 and alias.stdout == kernel.stdout,
          "x86_64: gate alias builds the same kernel")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        configured_build(tmp)
    sys.exit(bool(FAILS))
