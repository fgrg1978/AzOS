#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The ring-3 ELFs one ISA's rules build with cargo, read from make's own rule database.

    make -pqn | python3 tools/build/userspace_elfs.py <riscv64|aarch64|x86_64>

A target counts when its recipe passes one of the ISA's UFLAGS variables to cargo (a no_std program)
or runs the ISA's SDK_BUILD / SDK_CARGO (a std program), so a program added to mk/userspace.mk is
covered without a list here. Prints one target path a line.
"""
import re
import sys

ISAS = ("riscv64", "aarch64", "x86_64")
TARGET = re.compile(r"^(/[^\s:#=]+):(?!=)")
FLAGS = re.compile(r"\$\((\w*UFLAGS\w*|SDK_(?:BUILD|CARGO)_\w+)\)")


def isa_of(flags_var):
    for isa in ISAS:
        if isa.upper() in flags_var.upper():
            return isa
    return "riscv64"


def elfs(db, isa):
    found, target = [], None
    for line in db:
        if line.startswith("\t"):
            m = FLAGS.search(line) if target else None
            if m and isa_of(m.group(1)) == isa and target not in found:
                found.append(target)
            continue
        if line.startswith("#"):
            continue
        m = TARGET.match(line)
        target = m.group(1) if m else None
    return found


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ISAS:
        sys.exit(__doc__)
    print("\n".join(elfs(sys.stdin, sys.argv[1])))
