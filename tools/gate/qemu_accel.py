#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""What the per-ISA QEMU launchers (qemu_a64.py, qemu_x86.py) and the PATH tap (qemu_tap.py) share."""

import os
import sys

X86_TCG = "X86_TCG"  # how an x86_64 row says that it needs TCG: the reason, in the environment


def option(args, names):
    """The value of the last `-name value` in args."""
    got = None
    for i, a in enumerate(args[:-1]):
        if a in names or (a.startswith("--") and a[1:] in names):
            got = args[i + 1]
    return got


def cpus(args):
    """The CPUs a machine starts with: the last `-smp` (`4`, `cpus=4`, or the product of its topology), else the board's."""
    value = option(args, ("-smp",))
    if value is None:
        return 4 if (option(args, ("-M", "-machine")) or "").split(",")[0] == "raspi3b" else 1
    count, product = 0, 1
    for prop in value.split(","):
        name, sep, number = prop.partition("=")
        if not sep or name == "cpus":
            count = int(number or name)
        elif name != "maxcpus":
            product *= int(number)
    return count or product


def requested(own, launcher):
    """The gate-wide ACCEL as this launcher reads it.

    One ACCEL covers a mixed-ISA gate: `tcg` and `auto` apply to every launcher; `hvf` or `kvm`
    apply to the ISA that has it (`own`) and read as `auto` for the others.
    """
    accel = os.environ.get("ACCEL", "auto") or "auto"
    if accel not in ("auto", "tcg", "hvf", "kvm"):
        sys.exit(f"{launcher}: ACCEL={accel}: auto, tcg, hvf or kvm")
    return accel if accel in ("auto", "tcg", own) else "auto"


def named_accels(args):
    """Accelerators supplied by the row, including a QEMU fallback list."""
    choices = []
    for i, arg in enumerate(args):
        if arg.startswith("--"):
            arg = arg[1:]
        if arg == "-enable-kvm":
            choices.append("kvm")
        elif arg.startswith("-accel=") or (arg == "-accel" and i + 1 < len(args)):
            spec = args[i + 1] if arg == "-accel" else arg.partition("=")[2]
            for prop in spec.split(","):
                if prop.startswith("accel=") or "=" not in prop:
                    choices.append(prop.split("=")[-1])
                    break
        elif arg in ("-M", "-machine") and i + 1 < len(args):
            for prop in args[i + 1].split(","):
                if prop.startswith("accel="):
                    choices.extend(prop.partition("=")[2].split(":"))
    return choices


def note(isa, args):
    """Tag the row's verdict with the accelerator of one boot.

    qemu_tap.py appends `<isa>:<accel>` to `$CI_QTAP_REG.accel`; the gate reads it when it records the
    row's verdict and prints the totals at the end. A question to QEMU (`-L help`, `-M none`) boots nothing.
    """
    reg = os.environ.get("CI_QTAP_REG")
    if not reg or option(args, ("-M", "-machine")) == "none" or any(a.split(",")[-1] == "help" for a in args):
        return
    with open(reg + ".accel", "a", encoding="utf-8") as f:
        f.write(f"{isa}:{running_accel(args)}\n")


def running_accel(args):
    """The accelerator of a final argument list: QEMU takes TCG when none is named."""
    choices = named_accels(args) or ["tcg"]
    # With a fallback list, only QEMU knows which accelerator initialized.
    return choices[0] if len(choices) == 1 else "named"
