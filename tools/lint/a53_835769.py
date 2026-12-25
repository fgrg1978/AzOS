#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""a53_835769.py: a linked aarch64 image has no pair of Cortex-A53 erratum 835769.

On some Cortex-A53 up to r0p4 a 64-bit multiply-accumulate right after a load,
store or prefetch can give a wrong result. The compiler keeps the two apart
with a `nop` when its target says so (Kconfig A64_ERRATUM_835769,
arch/aarch64/boot/aarch64-unknown-none-softfloat.json); hand-written assembly
is not its business, and is read here like the rest.

  a53_835769.py ELF...        exit 1 and count the pairs of each image
  a53_835769.py --self-test   the lint's own canaries
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402,F401  (every tools/ module directory on sys.path)
from a53_843419 import code_of, is_load_store  # noqa: E402


def is_mac64(w):
    """MADD, MSUB, SMADDL, SMSUBL, UMADDL or UMSUBL into an X register, with an accumulator (XZR makes it a plain multiply)."""
    return w >> 24 == 0x9B and w >> 21 & 7 in (0, 1, 5) and w >> 10 & 31 != 31


def pairs(code, addr):
    words = struct.unpack_from(f"<{len(code) // 4}I", code)
    return [addr + 4 * i for i, w in enumerate(words[1:]) if is_mac64(w) and is_load_store(words[i])]


def self_test():
    ldr, stp, prfm, nop = 0xF9400041, 0xA9000440, 0xF9800040, 0xD503201F
    madd, msub, umaddl, mul, madd32, umulh = 0x9B021C20, 0x9B029C20, 0x9BA21C20, 0x9B027C20, 0x1B021C20, 0x9BC27C20
    bad = 0
    for what, words, want in [
        ("load, madd", [ldr, madd], 1), ("store pair, msub", [stp, msub], 1), ("prefetch, umaddl", [prfm, umaddl], 1),
        ("kept apart", [ldr, nop, madd], 0), ("plain multiply", [ldr, mul], 0), ("32 bits", [ldr, madd32], 0),
        ("high half", [ldr, umulh], 0), ("the other order", [madd, ldr], 0),
    ]:
        got = pairs(struct.pack(f"<{len(words)}I", *words), 0x1000)
        if len(got) != want or (want and got != [0x1000]):
            print(f"a53_835769: FAIL self-test: {what}: {got}")
            bad += 1
    return bad


def main(argv):
    if argv == ["--self-test"]:
        return 1 if self_test() else 0
    if not argv:
        print("a53_835769: no ELF named")
        return 1
    bad = 0
    for path in argv:
        with open(path, "rb") as f:
            code = code_of(f.read())
        found = [a for addr, body in code or [] for a in pairs(body, addr)]
        if not code:
            print(f"a53_835769: FAIL {path}: no aarch64 code")
        elif found:
            print(f"a53_835769: FAIL {path}: {len(found)} pair(s), the first at {found[0]:#x}")
        bad += not code or bool(found)
    if not bad:
        print(f"a53_835769: ok, {len(argv)} image(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
