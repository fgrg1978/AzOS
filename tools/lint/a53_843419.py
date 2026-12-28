#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""a53_843419.py: a linked aarch64 image has no sequence of Cortex-A53 erratum 843419.

On a Cortex-A53 up to r0p4 an `adrp` in the last two words of a 4 KiB page can
give a wrong address to a load or store that follows it closely. The linker
moves that access to a veneer (`--fix-cortex-a53-843419`); a link without the
flag leaves the sequence in the image, and nothing says so. The sequence, as
the linker looks for it:

  1  adrp Xn, at page offset 0xff8 or 0xffc
  2  a single-register load or store, or a store pair, that does not write Xn
  3  optionally one instruction that is no branch
  4  a load or store of the unsigned-offset form with base Xn

  a53_843419.py [--quiet] ELF...   exit 1 and name each sequence found
  a53_843419.py --self-test        the lint's own canaries
"""
import struct
import sys

PAGE = 4096
EM_AARCH64 = 0xB7


def is_adrp(w):
    return w & 0x9F000000 == 0x90000000


def is_load_store(w):
    load_pair = w & 0x3A400000 == 0x28400000
    return w & 0x0A000000 == 0x08000000 and not load_pair


def is_branch(w):
    """To a register, conditional, unconditional, compare and test."""
    return w & 0xFE000000 in (0xD6000000, 0x54000000) or w & 0x7C000000 in (0x14000000, 0x34000000)


def is_unsigned_offset(w):
    return w & 0x3B000000 == 0x39000000


def loads_to(w, rd):
    """Can the load/store `w` write the general register `rd`: a load into it, or a write-back of its base?"""
    simd = w & (1 << 26)
    if w & 0x3B000000 == 0x18000000:
        return not simd and w & 31 == rd
    pair = w & 0x3A000000 == 0x28000000
    load = w & (1 << 22) or (w & 0x3A000000 == 0x38000000 and w >> 22 & 3 != 0 and not simd)
    if load and not simd and (w & 31 == rd or (pair and w >> 10 & 31 == rd)):
        return True
    indexed = (pair and w >> 23 & 1) or (w & 0x3B200000 == 0x38000000 and w >> 10 & 1)
    return bool(indexed) and w >> 5 & 31 == rd


def sequence_at(words, i):
    """Does the erratum's sequence start at `words[i]`, whose page offset the caller has checked?"""
    if i + 2 >= len(words) or not is_adrp(words[i]):
        return False
    rd = words[i] & 31
    if not is_load_store(words[i + 1]) or loads_to(words[i + 1], rd):
        return False

    def hit(w):
        return is_unsigned_offset(w) and w >> 5 & 31 == rd

    if hit(words[i + 2]):
        return True
    return i + 3 < len(words) and not is_branch(words[i + 2]) and hit(words[i + 3])


def sequences(code, addr):
    """The addresses in `code`, loaded at `addr` (word aligned), where the sequence starts."""
    n = len(code) // 4
    words = struct.unpack_from(f"<{n}I", code)
    first = (PAGE - 8 - addr % PAGE) % PAGE
    return [addr + at for start in range(first, n * 4, PAGE) for at in (start, start + 4) if at < n * 4 and sequence_at(words, at // 4)]


def code_of(data):
    """[(address, bytes)] of the executable sections, or of the executable segments of a stripped image; None if not an aarch64 ELF64."""
    if data[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", data, 18)[0] != EM_AARCH64:
        return None
    phoff, shoff = struct.unpack_from("<QQ", data, 32)
    phentsize, phnum, shentsize, shnum = struct.unpack_from("<HHHH", data, 54)
    out = []
    for i in range(shnum if shoff else 0):
        _n, ty, flags, addr, off, size = struct.unpack_from("<IIQQQQ", data, shoff + i * shentsize)
        if ty == 1 and flags & 4:
            out.append((addr, data[off:off + size]))
    if not out:
        for i in range(phnum):
            ty, flags, off, addr, _pa, size = struct.unpack_from("<IIQQQQ", data, phoff + i * phentsize)
            if ty == 1 and flags & 1:
                out.append((addr, data[off:off + size]))
    return out


def self_test():
    adrp, ldr_other, nop, use, use_other, b = 0x90000001, 0xF9400062, 0xD503201F, 0xF9400020, 0xF9400040, 0x14000001
    into_x1, post_x1 = 0xF9400061, 0xF8408420

    def at(offset, words):
        code = bytearray(struct.pack("<I", nop) * 2048)
        struct.pack_into(f"<{len(words)}I", code, offset, *words)
        return sequences(bytes(code), 0x400000)

    bad = 0
    for what, offset, words, want in [
        ("captest load pair", 0xFF8, [0xF00029AE, 0xA9402F08, 0x910343E0, 0xB941C1CC], 0),
        ("store pair second", 0xFF8, [adrp, 0xA9002F08, nop, use], 1),
        ("the access follows", 0xFF8, [adrp, ldr_other, use], 1),
        ("one instruction between", 0xFFC, [adrp, ldr_other, nop, use], 1),
        ("one word earlier in the page", 0xFF4, [adrp, ldr_other, use], 0),
        ("the first word of a page", 0x1000, [adrp, ldr_other, use], 0),
        ("no load or store second", 0xFF8, [adrp, nop, use], 0),
        ("the second writes the base", 0xFF8, [adrp, into_x1, use], 0),
        ("the second writes the base back", 0xFF8, [adrp, post_x1, use], 0),
        ("a branch between", 0xFF8, [adrp, ldr_other, b, use], 0),
        ("another base", 0xFF8, [adrp, ldr_other, use_other, use_other], 0),
        ("the veneer's branch", 0xFF8, [adrp, ldr_other, b], 0),
    ]:
        got = at(offset, words)
        if len(got) != want or (want and got != [0x400000 + offset]):
            print(f"a53_843419: FAIL self-test: {what}: {[hex(a) for a in got]}")
            bad += 1
    return bad


def main(argv):
    if argv == ["--self-test"]:
        return 1 if self_test() else 0
    quiet = argv[:1] == ["--quiet"]
    argv = argv[quiet:]
    if not argv:
        print("a53_843419: no ELF named")
        return 1
    bad = 0
    for path in argv:
        with open(path, "rb") as f:
            code = code_of(f.read())
        if not code:
            print(f"a53_843419: FAIL {path}: no aarch64 code")
            bad += 1
            continue
        found = [a for addr, body in code for a in sequences(body, addr)]
        if found:
            print(f"a53_843419: FAIL {path}: {len(found)} sequence(s), the first at {found[0]:#x}: link with --fix-cortex-a53-843419")
            bad += 1
    if not bad and not quiet:
        print(f"a53_843419: ok, {len(argv)} image(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
