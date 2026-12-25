#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Host test of the system-image packer (tools/image/sysimage_pack.py) on
synthetic linked clients:

  1. two clients with the same window pass the compare, and one byte changed
     in either one's image text, read-only data or data template fails it
     (the upcall table excepted);
  2. SYSIMG.ELF holds the window as a read-only and a read-execute segment,
     nothing writable;
  3. a packed client keeps no window segment, its first program header after
     PT_PHDR is the system-image note (digest, base, length), and its
     relocation table lost the entries inside the window;
  4. the same for a packed relative table;
  5. a client of STDIMG.ELF, whose window comes before its own code, packs the
     same way, and its own pages leave the window's out.

Canary: SYSIMAGE_PACK_NOCOMPARE=1 skips the compare, so check 1 fails.

    python3 tools/image/test_sysimage_pack.py      (exit 0 = all pass)
"""
import os
import struct
import sys

import importlib.util

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

_spec = importlib.util.spec_from_file_location("sysimage_pack", os.path.join(azos_tools.ROOT, "tools/image/sysimage_pack.py"))
pk = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pk)

PAGE = 0x1000
BASE = 0x30_0000
fails = []


def check(cond, what):
    if not cond:
        fails.append(what)


def client(text=b"\x13\x00\x00\x00" * 8, ro=b"RODATA..", data=b"\x11" * 16 + b"DATA", relocs=(), base=BASE, own=0x20_1000):
    """A linked client: R headers+rela, RX text at `own`, the window (R, RX) at `base`, RW data
    with `.dynamic`. `data` starts with two upcall slots (16 bytes)."""
    layout = [  # name, type, flags, va, file offset, body
        (".rela.dyn", 4, 2, 0x20_0200, 0x200, b"".join(struct.pack("<QQq", off, 3, 0) for off in relocs)),
        (".text", 1, 6, own, 0x1000, b"\x01" * 16),
        (".sysimg.rodata", 1, 3, base, 0x2000, ro),
        (".sysimg.text", 1, 6, base + PAGE, 0x3000, text),
        (".sysimg.data", 1, 3, base + 2 * PAGE, 0x4000, data),
        (".sysimg.bss", 8, 3, base + 2 * PAGE + len(data), 0x4000 + len(data), b""),
    ]
    dyn_at = 0x4000 + 0x80
    dyn = struct.pack("<QQQQQQ", pk.DT_RELA, 0x20_0200, pk.DT_RELASZ, 24 * len(relocs), 0, 0)
    size = 0x5000
    b = bytearray(size)
    for _, _, _, _, off, body in layout:
        b[off:off + len(body)] = body
    b[dyn_at:dyn_at + len(dyn)] = dyn
    phs = [
        (pk.PT_PHDR, 4, 64, 0x20_0040, 0x20_0040, 56 * 7, 56 * 7, 8),
        (pk.PT_LOAD, 4, 0, 0x20_0000, 0x20_0000, 0x400, 0x400, PAGE),
        (pk.PT_LOAD, 5, 0x1000, own, own, 16, 16, PAGE),
        (pk.PT_LOAD, 6, 0x2000, base, base, len(ro), len(ro), PAGE),
        (pk.PT_LOAD, 5, 0x3000, base + PAGE, base + PAGE, len(text), len(text), PAGE),
        (pk.PT_LOAD, 6, 0x4000, base + 2 * PAGE, base + 2 * PAGE, 0x100, 0x200, PAGE),
        (pk.PT_DYNAMIC, 6, dyn_at, base + 2 * PAGE + 0x80, base + 2 * PAGE + 0x80, len(dyn), len(dyn), 8),
    ]
    phs[1:] = sorted(phs[1:], key=lambda p: (p[0] != pk.PT_LOAD, p[3]))
    names = b"\0" + b"\0".join(n.encode() for n, *_ in layout) + b"\0.shstrtab\0"
    shstr_at = len(b)
    b += names
    sh_at = len(b)
    sh = [bytes(64)]
    at = 1
    for name, ty, fl, va, off, body in layout:
        sh.append(struct.pack(pk.SHDR, at, ty, fl, va, off, len(body), 0, 0, 1, 0))
        at += len(name) + 1
    sh.append(struct.pack(pk.SHDR, at, 3, 0, 0, shstr_at, len(names), 0, 0, 1, 0))
    b += b"".join(sh)
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    struct.pack_into(pk.EHDR, b, 0, ident, 3, 0xF3, 1, own, 64, sh_at, 0, 64, 56, len(phs), 64, len(sh), len(sh) - 1)
    for i, p in enumerate(phs):
        struct.pack_into(pk.PHDR, b, 64 + 56 * i, *p)
    return pk.Elf(bytes(b))


def compare_refuses(**kw):
    try:
        pk.compare({"a": client(), "b": client(**kw)}, 16)
    except pk.PackError:
        return True
    return False


try:
    pk.compare({"a": client(), "b": client(data=b"\x22" * 16 + b"DATA")}, 16)
except pk.PackError as e:
    fails.append(f"1: clients that differ only in their upcall slots were refused: {e}")
check(compare_refuses(text=b"\x13\x00\x00\x00" * 7 + b"\x13\x00\x00\x01"), "1: a changed image text byte passed")
check(compare_refuses(ro=b"RODATA.!"), "1: a changed read-only byte passed")
check(compare_refuses(data=b"\x11" * 16 + b"DATx"), "1: a changed data template byte passed")

img, base, length = pk.sysimage_bytes(client(), PAGE)
e = pk.Elf(img)
loads = [p for p in e.ph if p[0] == pk.PT_LOAD]
check(base == BASE and length == 2 * PAGE, f"2: window {base:#x}+{length:#x}")
check([p[1] for p in loads] == [pk.PF_R, pk.PF_R | pk.PF_X], f"2: segment flags {[p[1] for p in loads]}")
check(img[loads[1][2]:loads[1][2] + 32] == b"\x13\x00\x00\x00" * 8, "2: the text is not at its offset")

dig = pk.digest(img)
packed = pk.Elf(pk.pack(client(relocs=(BASE + 8, BASE + 2 * PAGE + 8)), dig, base, length, PAGE))
check(not any(p[0] == pk.PT_LOAD and BASE <= p[3] < BASE + length for p in packed.ph), "3: a window segment stayed")
check(packed.ph[1][0] == pk.PT_NOTE, "3: the note is not first after PT_PHDR")
note = packed.d[packed.ph[1][2]:packed.ph[1][2] + packed.ph[1][5]]
check(note[8:12] == struct.pack("<I", pk.SYSIMAGE_NOTE_TYPE) and note[20:52] == dig, "3: the note does not name the image")
check(struct.unpack_from("<QI", note, 52) == (BASE, length), "3: the note's window")
first = next(p for p in packed.ph if p[0] == pk.PT_LOAD)
check(packed.ph[1][2] < first[2] + first[5] + PAGE, "3: the note is not beside the headers: the kernel may read it too late")
dyn = next(p for p in packed.ph if p[0] == pk.PT_DYNAMIC)
check(struct.unpack_from("<QQ", packed.d, dyn[2] + 16) == (pk.DT_RELASZ, 24), "3: the window relocation stayed")

check(pk.names_image(packed) and not pk.names_image(client()), "3: a packed client is not told from a linked one")

# 4: the same for the packed relative table (`DT_RELR`): an address and its bitmaps on both sides of the window's end.
inside = [BASE + 8 * i for i in range(0, 200, 3)]
outside = [BASE + 2 * PAGE + 8 * i for i in (0, 1, 5, 62, 63, 64, 130, 400)]
check(pk.relr_places(pk.relr_encode(inside + outside)) == inside + outside, "4: the table does not read back")
linked = client(relocs=(0,) * 8)
d = bytearray(linked.d)
table = pk.relr_encode(inside + outside)
d[0x200:0x200 + len(table)] = table
struct.pack_into("<QQQQ", d, 0x4080, pk.DT_RELR, 0x20_0200, pk.DT_RELRSZ, len(table))
packed = pk.Elf(pk.pack(pk.Elf(bytes(d)), dig, base, length, PAGE))
dyn = next(p for p in packed.ph if p[0] == pk.PT_DYNAMIC)
tag, size = struct.unpack_from("<QQ", packed.d, dyn[2] + 16)
check(tag == pk.DT_RELRSZ and pk.relr_places(packed.d[0x200:0x200 + size]) == outside, "4: the packed table's window relocations stayed")

# 5: the window of a program on `std` is one page above the image base, before its own code.
STD, OWN = 0x20_1000, 0x24_0000
std = client(base=STD, own=OWN, relocs=(STD + 8, STD + 2 * PAGE + 8))
img, base, length = pk.sysimage_bytes(std, PAGE)
check((base, length) == (STD, 2 * PAGE), f"5: window {base:#x}+{length:#x}")
packed = pk.Elf(pk.pack(std, pk.digest(img), base, length, PAGE))
loads = [p for p in packed.ph if p[0] == pk.PT_LOAD]
check([p[3] for p in loads] == [0x20_0000, STD + 2 * PAGE, OWN], f"5: segments {[hex(p[3]) for p in loads]}")
check(packed.read_va(OWN, 16) == b"\x01" * 16, "5: the program's own code is not at its address")
check(packed.d[packed.ph[1][2] + 20:packed.ph[1][2] + 52] == pk.digest(img) != dig, "5: the note does not name the std image")
check((pk.own_pages(std, PAGE), pk.own_pages(packed, PAGE)) == (5, 3), "5: the pages of its own")

for f in fails:
    print("FAIL", f)
sys.exit(1 if fails else 0)
