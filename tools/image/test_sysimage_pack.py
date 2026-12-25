#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Host test of the system-image packer (tools/image/sysimage_pack.py) on
synthetic linked clients:

  1. two clients with the same window pass the compare, and one byte changed
     in either one's image text, read-only data or data template fails it
     (the upcall table excepted);
  2. the image holds the window as a read-only and a read-execute segment,
     nothing writable, and the table of the words the kernel moves; a word that
     points out of the image and its data block is refused;
  3. a packed client keeps no window segment, its first program header after
     PT_PHDR is the system-image note (digest, base, length, bytes of data), its
     relocation table lost the entries inside the window, and its own pages leave the window's out;
  4. the same for a packed relative table;
  5. two links of a client, the image at another place in the second, differ in what the
     relocations change and nothing else: a distance held anywhere else is refused;
  6. the span a budget counts (`userspace/image_hashes.py`) leaves out the hole
     between the program and the image.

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

sys.path.insert(0, os.path.join(azos_tools.ROOT, "userspace"))
import image_hashes  # noqa: E402

PAGE = 0x1000
OWN = 0x20_1000
BASE = 0x100_0000
DATA = BASE + 2 * PAGE
END = DATA + 0x200
fails = []


def check(cond, what):
    if not cond:
        fails.append(what)


def client(text=b"\x13\x00\x00\x00" * 8, ro=b"RODATA..", data=b"\x11" * 16 + b"DATA", words=(), base=BASE, table=None, own=b"\x01" * 16):
    """A linked client: R headers and relocations, RX text and RW data of its own from `OWN`, then at `base` the window (R, RX) and
    the image's data block. `data` starts with two upcall slots (16 bytes). `words` are `(place, address)` with the image at
    `BASE`; one that lies in the image or points into it is where `base` puts it. `table` replaces the RELA table by a DT_RELR one."""
    placed = lambda at: at + base - BASE if BASE <= at <= END else at
    words = [(placed(at), placed(to)) for at, to in words]
    rela = b"".join(struct.pack("<QQQ", at, 3, to) for at, to in words) if table is None else table
    layout = [  # name, type, flags, va, file offset, body
        (".rela.dyn", 4, 2, 0x20_0200, 0x200, rela),
        (".text", 1, 6, OWN, 0x1000, own),
        (".data", 1, 3, OWN + PAGE, 0x2000, bytes(0x100)),
        (".sysimg.rodata", 1, 3, base, 0x3000, ro + bytes(0x800 - len(ro))),
        (".sysimg.text", 1, 6, base + PAGE, 0x4000, text),
        (".sysimg.data", 1, 3, base + 2 * PAGE, 0x5000, data + bytes(0x100 - len(data))),
        (".sysimg.bss", 8, 3, base + 2 * PAGE + 0x100, 0x5100, bytes(0x100)),
    ]
    dyn_at = 0x2080
    tags = (pk.DT_RELA, pk.DT_RELASZ) if table is None else (pk.DT_RELR, pk.DT_RELRSZ)
    dyn = struct.pack("<QQQQQQ", tags[0], 0x20_0200, tags[1], len(rela), 0, 0)
    size = 0x6000
    b = bytearray(size)
    for _, kind, _, _, off, body in layout:
        if kind != 8:
            b[off:off + len(body)] = body
    b[dyn_at:dyn_at + len(dyn)] = dyn
    for at, to in words:
        off = next(off + at - va for _, kind, _, va, off, body in layout if kind != 8 and va <= at < va + len(body))
        struct.pack_into("<Q", b, off, to)
    phs = [
        (pk.PT_PHDR, 4, 64, 0x20_0040, 0x20_0040, 56 * 8, 56 * 8, 8),
        (pk.PT_LOAD, 4, 0, 0x20_0000, 0x20_0000, 0x1000, 0x1000, PAGE),
        (pk.PT_LOAD, 5, 0x1000, OWN, OWN, 16, 16, PAGE),
        (pk.PT_LOAD, 6, 0x2000, OWN + PAGE, OWN + PAGE, 0x100, 0x100, PAGE),
        (pk.PT_LOAD, 6, 0x3000, base, base, 0x800, 0x800, PAGE),
        (pk.PT_LOAD, 5, 0x4000, base + PAGE, base + PAGE, len(text), len(text), PAGE),
        (pk.PT_LOAD, 6, 0x5000, base + 2 * PAGE, base + 2 * PAGE, 0x100, 0x200, PAGE),
        (pk.PT_DYNAMIC, 6, dyn_at, OWN + PAGE + 0x80, OWN + PAGE + 0x80, len(dyn), len(dyn), 8),
    ]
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
    struct.pack_into(pk.EHDR, b, 0, ident, 3, 0xF3, 1, OWN, 64, sh_at, 0, 64, 56, len(phs), 64, len(sh), len(sh) - 1)
    for i, p in enumerate(phs):
        struct.pack_into(pk.PHDR, b, 64 + 56 * i, *p)
    return pk.Elf(bytes(b))


def refused(what, *args):
    try:
        what(*args)
    except pk.PackError:
        return True
    return False


def compare_refuses(**kw):
    return refused(pk.compare, {"a": client(), "b": client(**kw)}, 16)


try:
    pk.compare({"a": client(), "b": client(data=b"\x22" * 16 + b"DATA")}, 16)
except pk.PackError as e:
    fails.append(f"1: clients that differ only in their upcall slots were refused: {e}")
check(compare_refuses(text=b"\x13\x00\x00\x00" * 7 + b"\x13\x00\x00\x01"), "1: a changed image text byte passed")
check(compare_refuses(ro=b"RODATA.!"), "1: a changed read-only byte passed")
check(compare_refuses(data=b"\x11" * 16 + b"DATx"), "1: a changed data template byte passed")

# In the window: pointers to its text, to the data block and to its end. In the program: one to the image, one to itself.
SHARED = [(BASE + 0x40, BASE + PAGE), (BASE + 0x48, DATA + 0x20), (BASE + 0x400, END)]
WORDS = SHARED + [(OWN + PAGE, BASE + PAGE + 4), (OWN + PAGE + 8, OWN), (DATA + 8, OWN + 4)]
img, base, length = pk.sysimage_bytes(client(words=WORDS), PAGE)
e = pk.Elf(img)
loads = [p for p in e.ph if p[0] == pk.PT_LOAD]
check(base == BASE and length == 2 * PAGE, f"2: window {base:#x}+{length:#x}")
check([p[1] for p in loads] == [pk.PF_R, pk.PF_R | pk.PF_X], f"2: segment flags {[p[1] for p in loads]}")
check(img[loads[1][2]:loads[1][2] + 32] == b"\x13\x00\x00\x00" * 8, "2: the text is not at its offset")
relr = [p for p in e.ph if p[0] == pk.PT_SYSIMAGE_RELR]
check(len(relr) == 1 and relr[0][3] == BASE and relr[0][6] == END - BASE, "2: the relocation header does not span the image and its data block")
check(relr[0][2] == PAGE + length and relr[0][2] + relr[0][5] == len(img), "2: the relocation table does not end the file")
check(pk.relr_places(img[relr[0][2]:]) == [at for at, _ in SHARED], "2: the table does not name each word of the window")
for bad in ((BASE + 0x40, OWN), (BASE + 0x40, END + 8), (BASE + 0x44, BASE), (BASE + PAGE + 8, BASE)):
    check(refused(pk.sysimage_bytes, client(words=[bad]), PAGE), f"2: the word at {bad[0]:#x} pointing to {bad[1]:#x} was taken")

dig = pk.digest(img)
packed = pk.Elf(pk.pack(client(words=WORDS), dig, PAGE))
check(not any(p[0] == pk.PT_LOAD and BASE <= p[3] < BASE + length for p in packed.ph), "3: a window segment stayed")
check(packed.ph[1][0] == pk.PT_NOTE, "3: the note is not first after PT_PHDR")
note = packed.d[packed.ph[1][2]:packed.ph[1][2] + packed.ph[1][5]]
check(note[8:12] == struct.pack("<I", pk.SYSIMAGE_NOTE_TYPE) and note[20:52] == dig, "3: the note does not name the image")
check(struct.unpack_from("<QII", note, 52) == (BASE, length, END - DATA), "3: the note's window and data block")
check(pk.named_image(packed) == (dig, BASE, length, END - DATA), "3: the note does not read back")
first = next(p for p in packed.ph if p[0] == pk.PT_LOAD)
check(packed.ph[1][2] < first[2] + first[5] + PAGE, "3: the note is not beside the headers: the kernel may read it too late")
check(pk.relative_words(packed) == dict(WORDS[len(SHARED):]), "3: the relocations left are not the ones outside the window")
check(pk.names_image(packed) and not pk.names_image(client()), "3: a packed client is not told from a linked one")
check((pk.own_pages(client(), PAGE), pk.own_pages(packed, PAGE)) == (6, 4), "3: the pages of its own")

# 4: the same for the packed relative table (`DT_RELR`): an address and its bitmaps on both sides of the window's end.
inside = [BASE + 8 * i for i in range(0, 200, 3)]
outside = [DATA + 8 * i for i in (0, 1, 5)]
apart = [BASE + 8 * i for i in (0, 1, 5, 62, 63, 64, 130, 400)]
check(pk.relr_places(pk.relr_encode(apart)) == apart, "4: a table with gaps does not read back")
packed = pk.Elf(pk.pack(client(table=pk.relr_encode(inside + outside)), dig, PAGE))
dyn = next(p for p in packed.ph if p[0] == pk.PT_DYNAMIC)
tag, size = struct.unpack_from("<QQ", packed.d, dyn[2] + 16)
check(tag == pk.DT_RELRSZ and pk.relr_places(packed.d[0x200:0x200 + size]) == outside, "4: the packed table's window relocations stayed")

# 5: `far` is the same program with the image one page higher.
near, far = client(words=WORDS), client(words=WORDS, base=BASE + PAGE)
check(not refused(pk.check_apart, "a", near, far), "5: a client whose relocations tell everything was refused")
distance = lambda base: struct.pack("<QQ", 0, base - OWN)
check(refused(pk.check_apart, "a", client(words=WORDS, own=distance(BASE)), client(words=WORDS, base=BASE + PAGE, own=distance(BASE + PAGE))),
      "5: code that holds the distance to the image passed")
check(refused(pk.check_apart, "a", near, client(words=WORDS[:-1], base=BASE + PAGE)), "5: a relocation of one link only passed")
check(refused(pk.check_apart, "a", near, near), "5: two links with the image at one place passed")

# 6: four pages of the program, then the image's data block, which is one.
check(image_hashes.image_layout("A.ELF", packed.d) == (0x20_0000, 0x20_3000 + END - DATA, 0), "6: a client's span counts the hole up to the image")
check(image_hashes.image_layout("A.ELF", client().d) == (0x20_0000, END, 0), "6: another program's span changed")

for f in fails:
    print("FAIL", f)
sys.exit(1 if fails else 0)
