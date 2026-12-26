#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The object of the jumps between a program and the system image it runs over (Kconfig SHARED_SYSIMAGE).

The kernel moves the image and the program apart, so no instruction of one may hold its distance to the other. A
jump is a stub of a few instructions beside its caller and a slot, one 8-byte word that holds the address it goes to. The
slot is an ordinary absolute relocation, so the link leaves a relative relocation for it and the kernel adds how far
the target moved. A stub may be a function's address in the program, so it starts with the ISA's landing pad.
A slot may only hold the address of a landing pad. A function without one is reached through a landing: a pad and a direct
branch, in the same part as the function.

    jump_object(isa, machine_flags, jumps, code, slots, properties, landings) -> bytes of an ELF64 relocatable object

`jumps` is a list of `(name, target, name_weak, target_weak)`. Stub `i` is alone in the section `<code>.<i>` and its slot
in `<slots>.<i>`, so `--gc-sections` drops the ones nothing uses. `landings` is a list of `(name, target)`, each alone in
`<code>.land.<i>`, for an ISA of `LANDINGS`.
"""
import struct

SHT_PROGBITS, SHT_SYMTAB, SHT_STRTAB, SHT_RELA, SHT_NOTE = 1, 2, 3, 4, 7
WRITE, ALLOC, EXEC, INFO = 1, 2, 4, 0x40
LOCAL, GLOBAL, WEAK = 0, 1 << 4, 2 << 4
FUNC, OBJECT = 2, 1

# ELF machine, the 64-bit absolute relocation, the stub, and the stub's relocations against its slot:
# `(offset, type, addend, against the label at this offset instead of the slot)`.
ISAS = {
    # lpad 0; auipc t1, %pcrel_hi(slot); ld t1, %pcrel_lo(.)(t1); jr t1
    "riscv64": (0xF3, 2, struct.pack("<IIII", 0x00000017, 0x00000317, 0x00033303, 0x00030067),
                ((4, 23, 0, None), (8, 24, 0, 4))),
    # bti c; adrp x16, slot; ldr x16, [x16, :lo12:slot]; br x16
    "aarch64": (0xB7, 257, struct.pack("<IIII", 0xD503245F, 0x90000010, 0xF9400210, 0xD61F0200),
                ((4, 275, 0, None), (8, 286, 0, None))),
    # endbr64; jmp *slot(%rip); int3
    "x86_64": (0x3E, 1, bytes.fromhex("f30f1efa" "ff2500000000") + b"\xcc" * 6, ((6, 2, -4, None),)),
}
STUB = 16
# The landing and its relocation against the target `(offset, type, addend)`, for an ISA whose compiler gives the C entry
# `main` of a Rust program no pad. LLVM puts `endbr64` in every global function of x86_64; riscv64 text is not guarded.
LANDINGS = {
    # bti c; b target
    "aarch64": (struct.pack("<II", 0xD503245F, 0x14000000), (4, 282, 0)),
}


def jump_object(isa, flags, jumps, code, slots, properties=b"", landings=()):
    machine, abs64, body, relocs = ISAS[isa]
    names, strings = bytearray(b"\0"), bytearray(b"\0")
    sections, blobs = [[0] * 10], [b""]

    def text(table, s):
        at = len(table)
        table.extend(s.encode() + b"\0")
        return at

    def section(name, kind, attrs, blob, link=0, info=0, align=8, entry=0):
        sections.append([text(names, name), kind, attrs, 0, 0, len(blob), link, info, align, entry])
        blobs.append(blob)
        return len(sections) - 1

    # Two local symbols a jump (its slot, and the label the riscv64 pair needs), then its name and its target.
    symbols, outer = [struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0)], []
    first = 1 + 2 * len(jumps)
    relas = []
    label = {}

    def symbol_of(target, weak=False):
        if target not in label:
            label[target] = first + len(outer)
            outer.append(struct.pack("<IBBHQQ", text(strings, target), WEAK if weak else GLOBAL, 0, 0, 0, 0))
        return label[target]

    for i, (name, target, name_weak, target_weak) in enumerate(jumps):
        c = section(f"{code}.{i}", SHT_PROGBITS, ALLOC | EXEC, body, align=STUB)
        s = section(f"{slots}.{i}", SHT_PROGBITS, ALLOC | WRITE, bytes(8))
        symbols.append(struct.pack("<IBBHQQ", 0, LOCAL | OBJECT, 0, s, 0, 8))
        symbols.append(struct.pack("<IBBHQQ", text(strings, f".Ljump{i}"), LOCAL, 0, c, 4, 0))
        slot = len(symbols) - 2
        outer.append(struct.pack("<IBBHQQ", text(strings, name), (WEAK if name_weak else GLOBAL) | FUNC, 0, c, 0, STUB))
        t = symbol_of(target, target_weak)
        relas.append((c, f".rela{code}.{i}", b"".join(
            struct.pack("<QQq", at, (slot + 1 if near is not None else slot) << 32 | kind, add) for at, kind, add, near in relocs)))
        relas.append((s, f".rela{slots}.{i}", struct.pack("<QQq", 0, t << 32 | abs64, 0)))
    for i, (name, target) in enumerate(landings):
        body, (at, kind, add) = LANDINGS[isa]
        c = section(f"{code}.land.{i}", SHT_PROGBITS, ALLOC | EXEC, body)
        outer.append(struct.pack("<IBBHQQ", text(strings, name), GLOBAL | FUNC, 0, c, 0, len(body)))
        relas.append((c, f".rela{code}.land.{i}", struct.pack("<QQq", at, symbol_of(target) << 32 | kind, add)))
    if properties:
        section(".note.gnu.property", SHT_NOTE, ALLOC, properties)
    strtab_at = len(sections) + len(relas) + 1
    for of, name, blob in relas:
        section(name, SHT_RELA, INFO, blob, link=strtab_at - 1, info=of, entry=24)
    section(".symtab", SHT_SYMTAB, 0, b"".join(symbols + outer), link=strtab_at, info=first, entry=24)
    section(".strtab", SHT_STRTAB, 0, bytes(strings), align=1)
    section(".note.GNU-stack", SHT_PROGBITS, 0, b"", align=1)
    text(names, ".shstrtab")
    sections.append([len(names) - len(".shstrtab") - 1, SHT_STRTAB, 0, 0, 0, len(names), 0, 0, 1, 0])
    blobs.append(bytes(names))

    out = bytearray(64)
    for s, blob in zip(sections[1:], blobs[1:]):
        out += bytes(-len(out) % s[8])
        s[4] = len(out)
        out += blob
    out += bytes(-len(out) % 8)
    struct.pack_into("<16sHHIQQQIHHHHHH", out, 0, b"\x7fELF\x02\x01\x01", 1, machine, 1, 0, 0, len(out), flags,
                     64, 0, 0, 64, len(sections), len(sections) - 1)
    for s in sections:
        out += struct.pack("<IIQQQQIIQQ", *s)
    return bytes(out)
