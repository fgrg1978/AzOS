#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""What the per-ISA QEMU launchers (qemu_a64.py, qemu_x86.py) share."""

import os
import sys


def option(args, names):
    """The value of the last `-name value` in args."""
    got = None
    for i, a in enumerate(args[:-1]):
        if a in names or (a.startswith("--") and a[1:] in names):
            got = args[i + 1]
    return got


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


def note(isa, accel, args):
    """Tag the row's verdict with the accelerator it ran under.

    The launcher appends `<isa>:<accel>` to `$CI_QTAP_REG.accel`; the gate reads it
    when it records the row's verdict and prints the totals at the end.
    """
    reg = os.environ.get("CI_QTAP_REG")
    if reg:
        if accel is None:
            choices = named_accels(args)
            # With a fallback list, only QEMU knows which accelerator initialized.
            accel = choices[0] if len(choices) == 1 else "named"
        with open(reg + ".accel", "a", encoding="utf-8") as f:
            f.write(f"{isa}:{accel}\n")
