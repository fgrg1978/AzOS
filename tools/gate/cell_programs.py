#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The gate's kernels of the three ISAs enable the same programs.

  cell_programs.py <riscv64> <aarch64> <x86_64> [<the next cell's three>...]

Each triple is one cell of the gate (generic, robot, and both with the Linux personality), expanded by olddefconfig
(tools/gate/ci/area/gate-core.sh `gate_config`). A kernel starts and grants a program only when its configuration
enables it (Kconfig USERSPACE_<NAME>), so a program one column lacks fails its rows on that ISA alone. Compared are every
USERSPACE_ symbol and every line of $GATE_KCONFIG_EXTRA, what the gate adds to each defconfig. Exit 1 names each
difference ONLY does not list, and each line of ONLY that no cell shows."""
import os
import re
import sys

ISAS = ("riscv64", "aarch64", "x86_64")
# A program some ISAs have no use for (and the placement it depends on): the ISAs without it, and why.
NO_X86_RTC = (("x86_64",), "x86_64's clock stays in the kernel: its index port also masks the NMI (crates/drivers/rtc/Kconfig.rtc)")
X86_KEYBOARD = (("riscv64", "aarch64"), "the robot cell has a USB keyboard only on x86_64 (config/fragments/overlays/gui-x86_64.frag)")
X86_ACPI = (("riscv64", "aarch64"), "the service that runs the firmware's AML exists only on x86_64 (config/arch/Kconfig.isa-x86_64)")
ONLY = {
    "X86_ACPI_SERVICE": X86_ACPI, "USERSPACE_ACPID": X86_ACPI,
    "DRV_RTC_PLACEMENT_RING3": NO_X86_RTC, "USERSPACE_RTCDRV": NO_X86_RTC,
    "DRV_USB_HID_PLACEMENT_RING3": X86_KEYBOARD, "USERSPACE_HIDDRV": X86_KEYBOARD,
}
ON = re.compile(r"^CONFIG_(\w+)=y$", re.M)


def problems(cells, extra):
    """cells: [(name, {isa: the text of its configuration})]; extra: the lines the gate adds."""
    out, used = [], set()
    asked = set(ON.findall(extra))
    if not any(s.startswith("USERSPACE_") for s in asked):
        out.append("GATE_KCONFIG_EXTRA asks for no program")
    for name, texts in cells:
        on = {isa: {s for s in ON.findall(texts[isa]) if s in asked or s.startswith("USERSPACE_")} for isa in ISAS}
        for isa in ISAS:
            if "CONFIG_ARCH_%s=y" % isa.upper() not in texts[isa].splitlines():
                out.append("%s: the %s configuration is of another ISA" % (name, isa))
        for symbol in sorted(set().union(*on.values())):
            without = tuple(isa for isa in ISAS if symbol not in on[isa])
            if not without:
                continue
            if without == ONLY.get(symbol, ((), ""))[0]:
                used.add(symbol)
            else:
                out.append("%s: CONFIG_%s is on, but not on %s" % (name, symbol, ", ".join(without)))
    out += ["ONLY lists %s, which no cell shows" % s for s in sorted(set(ONLY) - used)]
    return out


def main(argv):
    if not argv or len(argv) % 3:
        print(__doc__, file=sys.stderr)
        return 2
    cells = []
    for i in range(0, len(argv), 3):
        texts = {}
        for isa, path in zip(ISAS, argv[i:i + 3]):
            with open(path, encoding="utf-8") as f:
                texts[isa] = f.read()
        cells.append((os.path.basename(argv[i + 2]), texts))
    bad = problems(cells, os.environ.get("GATE_KCONFIG_EXTRA", ""))
    for line in bad:
        print("cell_programs: " + line)
    if bad:
        print("FATAL: the gate's riscv64, aarch64 and x86_64 kernels do not enable the same programs")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
