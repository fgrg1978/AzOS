#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Seeded Kconfig combinations derived from the native gate cells."""
import argparse
import os
from pathlib import Path
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import kconfiglib as kc  # noqa: E402

ISAS = ("riscv64", "aarch64", "x86_64")
# A drone has no default for these: the build refuses it until it names them.
DRONE_LIMITS = {"ESTOP_STALL_FLIGHT_MS": "50"}
# The build also refuses a drone without the stop pin, which needs the board's I/O.
STOP_PIN = ("BOARD_IO", "KILL_SWITCH")
# Keep the cell's build environment and the log level used by kernel-*.
FIXED_CHOICES = ("ARCH_", "BOARD_", "BUILD_TYPE_", "LOG_LEVEL_")


def base_config(isa):
    return Path("config/defconfigs") / f"generic-sbc-{isa}-dev+qemu+native+gui.config"


def generate(base, seed, output, kconfig="Kconfig"):
    k = kc.Kconfig(str(kconfig), warn_to_stderr=False)
    k.load_config(str(base))
    before = {s.name: s.str_value for s in k.unique_defined_syms}
    rng = random.Random(seed)
    for node in k.node_iter():
        item = node.item
        if isinstance(item, kc.Choice):
            if any(s.name.startswith(FIXED_CHOICES) for s in item.syms):
                continue
            if item.visibility:
                choices = [s for s in item.syms if s.visibility == item.visibility]
                if choices:
                    rng.choice(choices).set_value(item.visibility)
        elif isinstance(item, kc.Symbol) and item.choice is None:
            if item.orig_type in (kc.BOOL, kc.TRISTATE):
                if item.assignable:
                    item.set_value(rng.choice(item.assignable))
    drone = k.syms.get("ROBOT_DRONE")
    if drone is not None and drone.tri_value:
        for name, value in DRONE_LIMITS.items():
            if name in k.syms:
                k.syms[name].set_value(value)
        for name in STOP_PIN:
            if name in k.syms:
                k.syms[name].set_value(2)
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    k.write_config(str(output), save_old=False)
    changed = {s.name: s for s in k.unique_defined_syms if s.str_value != before[s.name]}
    return changed


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--arch", choices=ISAS, required=True)
    p.add_argument("--seed", type=int, required=True)
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    generate(base_config(args.arch), args.seed, args.out)
    print(f"randconfig {args.arch} seed={args.seed}: {args.out}")


if __name__ == "__main__":
    main()
