#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The one way a gate row starts qemu-system-riscv64: the hart has Zkr.

QEMU's default rv64 hart has no Zkr, and its device tree carries only `rng-seed`, which the early
KASLR does not take: an image would run unslid and without a CPU entropy source, while aarch64 and
x86_64 boots get a seed from QEMU. This launcher gives every riscv64 boot the same.

  qemu_rv.py [--no-zkr] <qemu-system-riscv64 arguments>

  no -cpu        `-cpu rv64,zkr=on`
  -cpu rv64,P    `-cpu rv64,P,zkr=on` (a `zkr=` in P is kept: `zkr=off` boots without)
  --no-zkr       the arguments as given: the stock hart, no seed, the image unslid. A row that
                 judges an unslid layout (a debugger reading link-time addresses) or the path of a
                 board with no CPU entropy source says so with it.

The binary is $QEMU, else qemu-system-riscv64.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402,F401
import qemu_accel  # noqa: E402

CPU = "rv64"
ZKR = "zkr=on"
MODELS = (CPU, "max")


def cpu_value(value):
    """The -cpu value with Zkr on, unless the row named it."""
    model, *props = value.split(",")
    if model not in MODELS or any(p.startswith("zkr=") for p in props):
        return value
    return ",".join([model, *props, ZKR])


def arguments(argv):
    """argv with the Zkr hart (the module doc)."""
    if argv[:1] == ["--no-zkr"]:
        return argv[1:]
    args = list(argv)
    if qemu_accel.option(args, ("-cpu",)) is None:
        return ["-cpu", f"{CPU},{ZKR}"] + args
    last = max(i for i, a in enumerate(args[:-1]) if a == "-cpu")
    args[last + 1] = cpu_value(args[last + 1])
    return args


def main(argv):
    args = arguments(argv)
    qemu = os.environ.get("QEMU") or "qemu-system-riscv64"
    os.execvp(qemu, [qemu] + args)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
