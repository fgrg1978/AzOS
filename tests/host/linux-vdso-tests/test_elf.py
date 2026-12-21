#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The Linux personality's vDSO shared object has the shape a C library accepts and nothing more.

    test_elf.py ISA=FILE...              check each object (exit 1 on a finding)
    test_elf.py --self-test ISA=FILE...  each planted defect in a copy of FILE must be reported

A library reaches the object through AT_SYSINFO_EHDR and walks its headers, so the object is one
read-execute segment, a dynamic section with symbols, hashes and a version definition, and no
relocation, no needed library and no writable memory.
"""

import struct
import sys

ISAS = {
    "riscv64": (243, "LINUX_4.15", b"__vdso_getrandom"),
    "aarch64": (183, "LINUX_2.6.39", b"__kernel_getrandom"),
    "x86_64": (62, "LINUX_2.6", b"__vdso_getrandom"),
}
PAGE = 4096
PT_LOAD, PT_DYNAMIC = 1, 2
PF_X, PF_W = 1, 2
DT = {"NEEDED": 1, "HASH": 4, "STRTAB": 5, "SYMTAB": 6, "RELA": 7, "REL": 17, "TEXTREL": 22, "JMPREL": 23,
      "SONAME": 14, "RELR": 36, "GNU_HASH": 0x6FFFFEF5, "VERSYM": 0x6FFFFFF0, "VERDEF": 0x6FFFFFFC}
FORBIDDEN = ("NEEDED", "RELA", "REL", "TEXTREL", "JMPREL", "RELR")
REQUIRED = ("HASH", "GNU_HASH", "STRTAB", "SYMTAB", "VERSYM", "VERDEF")


def u(fmt, data, at):
    return struct.unpack_from("<" + fmt, data, at)


def cstr(data, at):
    return data[at:data.index(b"\0", at)]


def check(data, isa):
    """The findings for the object `data` built for `isa` (empty when it is right)."""
    machine, node, symbol = ISAS[isa]
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return ["not a little-endian ELF64"]
    out = []
    e_type, e_machine = u("HH", data, 16)
    phoff, phentsize, phnum = u("Q", data, 32)[0], *u("HH", data, 54)
    if e_type != 3 or e_machine != machine:
        out.append(f"e_type {e_type} e_machine {e_machine}: want a shared object of {isa}")
    phdrs = [u("IIQQQQQQ", data, phoff + i * phentsize) for i in range(phnum)]
    loads = [p for p in phdrs if p[0] == PT_LOAD]
    dynamic = [p for p in phdrs if p[0] == PT_DYNAMIC]
    out += [f"segment type {p[0]:#x} is writable and executable" for p in phdrs if p[1] & PF_W and p[1] & PF_X]
    out += [f"load segment at {p[3]:#x} is writable" for p in loads if p[1] & PF_W]
    if len(loads) != 1 or loads[0][1] & PF_X == 0:
        out.append("want exactly one executable PT_LOAD")
    if len(dynamic) != 1:
        out.append("want exactly one PT_DYNAMIC")
    if out or not loads or not dynamic:
        return out
    _, _, load_off, load_va, _, filesz, memsz, _ = loads[0]
    if memsz > PAGE or filesz > PAGE:
        out.append(f"the segment is {max(memsz, filesz)} bytes: more than a page")

    def offset(va):
        assert load_va <= va < load_va + memsz, f"{va:#x} is outside the segment"
        return va - load_va + load_off

    tags = {}
    dyn_off = dynamic[0][2]
    for at in range(dyn_off, dyn_off + dynamic[0][5], 16):
        tag, val = u("qQ", data, at)
        if tag == 0:
            break
        tags.setdefault(tag, val)
    out += [f"dynamic tag {name} present" for name in FORBIDDEN if DT[name] in tags]
    out += [f"dynamic tag {name} missing" for name in REQUIRED if DT[name] not in tags]
    if out:
        return out
    strtab, symtab = offset(tags[DT["STRTAB"]]), offset(tags[DT["SYMTAB"]])
    nsyms = u("II", data, offset(tags[DT["HASH"]]))[1]
    versym = offset(tags[DT["VERSYM"]])
    names = {}
    at = offset(tags[DT["VERDEF"]])
    while True:
        _, _, ndx, _, _, aux, nxt = u("HHHHIII", data, at)
        names[ndx] = cstr(data, strtab + u("I", data, at + aux)[0])
        if nxt == 0:
            break
        at += nxt
    exported = {}
    for i in range(1, nsyms):
        name, info, _, shndx, value, _ = u("IBBHQQ", data, symtab + i * 24)
        if shndx != 0:
            exported[cstr(data, strtab + name)] = (info, value, u("H", data, versym + 2 * i)[0] & 0x7FFF)
    if set(exported) != {symbol}:
        out.append(f"exports {sorted(n.decode() for n in exported)}: want only {symbol.decode()}")
        return out
    info, value, version = exported[symbol]
    if info & 15 != 2:
        out.append(f"{symbol.decode()} is not a function")
    if not load_va <= value < load_va + filesz:
        out.append(f"{symbol.decode()} at {value:#x} is outside the segment")
    if names.get(version) != node.encode():
        out.append(f"{symbol.decode()} has version {names.get(version)}: want {node}")
    return out


def patch(data, old, new):
    assert len(old) == len(new) and data.count(old) == 1, f"{old!r} is not one place in the object"
    return data.replace(old, new)


def retag(data, tag, new):
    out = bytearray(data)
    phoff, phentsize, phnum = u("Q", data, 32)[0], *u("HH", data, 54)
    for i in range(phnum):
        p = u("IIQQQQQQ", data, phoff + i * phentsize)
        if p[0] == PT_DYNAMIC:
            for at in range(p[2], p[2] + p[5], 16):
                if u("q", data, at)[0] == tag:
                    struct.pack_into("<q", out, at, new)
                    return bytes(out)
    raise AssertionError(f"no dynamic tag {tag:#x}")


def load_flags(data, flags):
    out = bytearray(data)
    phoff, phentsize, phnum = u("Q", data, 32)[0], *u("HH", data, 54)
    for i in range(phnum):
        at = phoff + i * phentsize
        if u("I", data, at)[0] == PT_LOAD:
            struct.pack_into("<I", out, at + 4, flags)
    return bytes(out)


def self_test(isa, data):
    """Every planted defect must be reported, and the object itself must pass."""
    node, symbol = ISAS[isa][1].encode(), ISAS[isa][2]
    plants = {
        "symbol dropped": patch(data, symbol, symbol[:-1] + b"x"),
        "writable segment": load_flags(data, 5 | PF_W),
        "write and execute": load_flags(data, 7),
        "wrong version": patch(data, node + b"\0", node[:-1] + b"X\0"),
        "relocation left": retag(data, DT["SONAME"], DT["RELA"]),
        "library needed": retag(data, DT["SONAME"], DT["NEEDED"]),
    }
    bad = [] if not check(data, isa) else [f"{isa}: the object has findings: {check(data, isa)}"]
    bad += [f"{isa}: '{name}' went unreported" for name, mutated in plants.items() if not check(mutated, isa)]
    return bad


def main(argv):
    self_testing = "--self-test" in argv
    pairs = [a.split("=", 1) for a in argv if a != "--self-test"]
    if not pairs or any(len(p) != 2 or p[0] not in ISAS for p in pairs):
        print(__doc__)
        return 2
    bad = []
    for isa, path in pairs:
        with open(path, "rb") as f:
            data = f.read()
        bad += self_test(isa, data) if self_testing else [f"{isa}: {m}" for m in check(data, isa)]
    for line in bad:
        print("FAIL", line)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
