#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The kernel cells of the official compile check, and the `make check` arguments of each.

    python3 tools/build/check_cells.py list [ISA...]   the cells (all ISAs by default), one a line
    python3 tools/build/check_cells.py args CELL       its `make check` arguments
    python3 tools/build/check_cells.py --self-test

A cell is `kernel-<isa>` (generic with the Linux personality), `kernel-<preset>[.native][.ktest]-<isa>` or
`kernel-sel-<isa>` (generic with the selection in CMT_SELECTS). `.native` is the preset's native-only system
(config/defconfigs/<preset>-sbc-<isa>-dev+qemu+native+gui.config), `.ktest` adds the in-kernel tests. An unknown
cell is an error, never an empty argument list.
"""
import os
import re
import sys

ISAS = ("riscv64", "aarch64", "x86_64")
PRESETS = ("desktop", "server", "robot", "pci-selftests")
SBC = ("generic", "robot")
PCI_ISAS = ("aarch64", "x86_64")
ROOT = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))


def cells(isas=ISAS):
    out = []
    for isa in isas:
        out += ["kernel-" + isa, "kernel-desktop-" + isa, "kernel-server-" + isa]
        out += ["kernel-%s.native%s-%s" % (p, k, isa) for p in SBC for k in ("", ".ktest")]
        out.append("kernel-robot-" + isa)
        if isa in PCI_ISAS:
            out.append("kernel-pci-selftests-" + isa)
    if "aarch64" in isas:
        out.append("kernel-sel-aarch64")
    return out


def args(cell, env=None):
    env = os.environ if env is None else env
    m = re.fullmatch(r"kernel-(?:(?P<spec>[a-z-]+(?:\.[a-z]+)*)-)?(?P<isa>riscv64|aarch64|x86_64)", cell)
    if not m:
        raise ValueError("not a kernel cell: %r" % cell)
    isa, spec = m.group("isa"), m.group("spec") or "generic"
    preset, *flags = spec.split(".")
    if preset == "sel" and not flags:
        return ["ARCH=" + isa, "CHECK_PRESET=generic", "CHECK_SELECT=" + (env.get("CMT_SELECTS") or "ctx-probe,ipc-census"),
                "CHECK_CELL=" + cell]
    if preset not in SBC + PRESETS or len(set(flags)) != len(flags) or not set(flags) <= {"native", "ktest"} \
            or "native" in flags and preset not in SBC or preset == "pci-selftests" and isa not in PCI_ISAS:
        raise ValueError("not a kernel cell: %r" % cell)
    select = [] if cell == "kernel-" + isa or preset in ("desktop", "server", "pci-selftests") else ["qemu"]
    out = ["ARCH=" + isa, "CHECK_PRESET=" + preset, "CHECK_SELECT=" + ",".join(select + ["ktest"] * ("ktest" in flags)),
           "CHECK_CELL=" + cell]
    if "native" in flags:
        out.append("CHECK_DEFCONFIG_%s=config/defconfigs/%s-sbc-%s-dev+qemu+native+gui.config" % (isa, preset, isa))
    return out


def self_test():
    bad = []

    def expect(what, ok):
        if not ok:
            bad.append(what)

    every = cells()
    expect("cells are unique", len(every) == len(set(every)))
    for c in every:
        try:
            a = args(c, {})
        except ValueError as e:
            bad.append(str(e))
            continue
        for d in (x.split("=", 1)[1] for x in a if x.startswith("CHECK_DEFCONFIG_")):
            expect("%s: %s is not in the tree" % (c, d), os.path.isfile(os.path.join(ROOT, d)))
    for isa in ISAS:
        for p in SBC:
            expect("%s %s: native and native with ktest" % (p, isa),
                   {"kernel-%s.native-%s" % (p, isa), "kernel-%s.native.ktest-%s" % (p, isa)} <= set(every))
        expect("ktest reaches the cell on " + isa, "CHECK_SELECT=qemu,ktest" in args("kernel-generic.native.ktest-" + isa, {}))
    expect("the old cells stay", {"kernel-riscv64", "kernel-desktop-x86_64", "kernel-server-aarch64", "kernel-sel-aarch64"} <= set(every))
    expect("kernel-<isa> is generic with no selection", args("kernel-x86_64", {})[:3] == ["ARCH=x86_64", "CHECK_PRESET=generic", "CHECK_SELECT="])
    expect("CMT_SELECTS reaches the sel cell", "CHECK_SELECT=a,b" in args("kernel-sel-aarch64", {"CMT_SELECTS": "a,b"}))
    expect("each cell has a configuration file of its own", len({a for c in every for a in args(c, {}) if a.startswith("CHECK_CELL=")}) == len(every))
    expect("one ISA lists its own cells only", all(c.endswith("-riscv64") for c in cells(("riscv64",))))
    for wrong in ("kernel-", "kernel-mips", "kernel-desktop.native-x86_64", "kernel-generic.ktest.ktest-x86_64",
                  "kernel-nosuch-aarch64", "kernel-pci-selftests-riscv64", "kernel-generic.fast-x86_64"):
        try:
            args(wrong, {})
            bad.append("canary: %r gave arguments" % wrong)
        except ValueError:
            pass
    for b in bad:
        print("check_cells --self-test:", b)
    print("check_cells --self-test: " + ("FAIL" if bad else "ok (%d cells)" % len(every)))
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    if argv[:1] == ["list"] and set(argv[1:]) <= set(ISAS):
        print("\n".join(cells(tuple(i for i in ISAS if i in argv[1:]) if argv[1:] else ISAS)))
        return 0
    if len(argv) == 2 and argv[0] == "args":
        try:
            print(" ".join(args(argv[1])))
        except ValueError as e:
            print("check_cells: %s" % e, file=sys.stderr)
            return 2
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
