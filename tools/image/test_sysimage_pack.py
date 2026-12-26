#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Host test of the system-image packer (tools/image/sysimage_pack.py) on
synthetic linked clients:

  1. two clients with the same window pass the compare, and one byte changed
     in either one's image text, read-only data or data template fails it
     (what the upcall table holds excepted);
  2. the image holds the window as a read-only and a read-execute segment,
     nothing writable, and the table of the words the kernel moves; a word that
     points out of the image and its data block is refused;
  3. a packed client keeps no window segment, its first program header after
     PT_PHDR is the system-image note (digest, base, length, bytes of data), its
     relocation table lost the entries inside the window, and its own pages leave the window's out;
     the note is in the bytes the kernel judges a large image by, however long the first segment is, and
     a client without room for it, or with another note past those bytes, is not packed;
  4. the same for a packed relative table;
  5. two links of a client, the image at another place in the second, differ in what the
     relocations change and nothing else: a distance held anywhere else is refused;
  6. the span a budget counts (`userspace/image_hashes.py`) leaves out the hole
     between the program and the image;
  7. the image keeps the GNU property note of its objects, and a client that lost the landing-pad mark of its static
     build, or that holds an address of code without a pad, is refused;
  8. a client's upcall table has pages of its own behind the window, which a program header names, each slot is code of the
     program (or empty, for a function a program may lack), and no other word of the image's data block holds an address of the
     program.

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
CALLS = BASE + 2 * PAGE
DATA = CALLS + PAGE
END = DATA + 0x200
# The relocations, after room for more program headers than any client has.
RELA_AT = 0x300
# Where the first segment keeps the room of the note.
ROOM_AT = 0x800
MARKS_AT = 0x900
fails = []


def check(cond, what):
    if not cond:
        fails.append(what)


def client(text=b"\x13\x00\x00\x00" * 8, ro=b"RODATA..", calls=b"\x11" * 16, vdso=b"VDSO", data=b"DATA", words=(), base=BASE, table=None, own=b"\x01" * 16,
           first=PAGE, room=pk.NOTE_ROOM_LEN, noted=None, marks=None, machine=0xF3, tight=0):
    """A linked client: R headers and relocations, RX text and RW data of its own from `OWN`, then at `base` the window (R, RX) and
    the image's data block: `calls`, two upcall slots, the `vdso` word in their page, and `data` a page behind them, less `tight` bytes. `words` are `(place, address)` with the image at
    `BASE`; one that lies in the image or points into it is where `base` puts it. `table` replaces the RELA table by a DT_RELR one.
    `first` is the length of the first segment, `room` what it keeps for the packer's note, and `noted` the place in the file of a
    note of the program's own. `marks` is its GNU property note."""
    placed = lambda at: at + base - BASE if BASE <= at <= END else at
    words = [(placed(at), placed(to)) for at, to in words]
    rela = b"".join(struct.pack("<QQQ", at, 3, to) for at, to in words) if table is None else table
    lo, more = OWN - first, first - PAGE
    layout = [  # name, type, flags, va, file offset, body
        (".rela.dyn", 4, 2, lo + RELA_AT, RELA_AT, rela),
        (pk.NOTE_ROOM, 1, 2, lo + ROOM_AT, ROOM_AT, bytes(room)),
        (".text", 1, 6, OWN, more + 0x1000, own),
        (".data", 1, 3, OWN + PAGE, more + 0x2000, bytes(0x100)),
        (".sysimg.rodata", 1, 3, base, more + 0x3000, ro + bytes(0x800 - len(ro))),
        (".sysimg.text", 1, 6, base + PAGE, more + 0x4000, text),
        (".sysimg.calls", 1, 3, base + 2 * PAGE, more + 0x5000, calls),
        (".sysimg.vdso", 1, 3, base + 2 * PAGE + 0x80, more + 0x5080, vdso),
        (".sysimg.data", 1, 3, base + 3 * PAGE - tight, more + 0x6000 - tight, data + bytes(0x100 - len(data))),
        (".sysimg.bss", 8, 3, base + 3 * PAGE + 0x100, more + 0x6100, bytes(0x100)),
    ]
    dyn_at = more + 0x2080
    tags = (pk.DT_RELA, pk.DT_RELASZ) if table is None else (pk.DT_RELR, pk.DT_RELRSZ)
    dyn = struct.pack("<QQQQQQ", tags[0], lo + RELA_AT, tags[1], len(rela), 0, 0)
    size = more + 0x7000
    b = bytearray(size)
    for _, kind, _, _, off, body in layout:
        if kind != 8:
            b[off:off + len(body)] = body
    b[dyn_at:dyn_at + len(dyn)] = dyn
    for at, to in words:
        off = next(off + at - va for _, kind, _, va, off, body in layout if kind != 8 and va <= at < va + len(body))
        struct.pack_into("<Q", b, off, to)
    phs = [
        (pk.PT_PHDR, 4, 64, lo + 64, lo + 64, 56 * 8, 56 * 8, 8),
        (pk.PT_LOAD, 4, 0, lo, lo, first, first, PAGE),
        (pk.PT_LOAD, 5, more + 0x1000, OWN, OWN, 16, 16, PAGE),
        (pk.PT_LOAD, 6, more + 0x2000, OWN + PAGE, OWN + PAGE, 0x100, 0x100, PAGE),
        (pk.PT_LOAD, 6, more + 0x3000, base, base, 0x800, 0x800, PAGE),
        (pk.PT_LOAD, 5, more + 0x4000, base + PAGE, base + PAGE, len(text), len(text), PAGE),
        (pk.PT_LOAD, 6, more + 0x5000, base + 2 * PAGE, base + 2 * PAGE, PAGE + 0x100, PAGE + 0x200, PAGE),
        (pk.PT_DYNAMIC, 6, dyn_at, OWN + PAGE + 0x80, OWN + PAGE + 0x80, len(dyn), len(dyn), 8),
    ] + ([(pk.PT_NOTE, 4, noted, lo + noted, lo + noted, 0x20, 0x20, 4)] if noted else []) + (
        [(pk.PT_GNU_PROPERTY, 4, MARKS_AT, lo + MARKS_AT, lo + MARKS_AT, len(marks), len(marks), 8)] if marks else [])
    b[MARKS_AT:MARKS_AT + len(marks or b"")] = marks or b""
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
    struct.pack_into(pk.EHDR, b, 0, ident, 3, machine, 1, OWN, 64, sh_at, 0, 64, 56, len(phs), 64, len(sh), len(sh) - 1)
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
    return refused(pk.compare, {"a": client(), "b": client(**kw)})


try:
    pk.compare({"a": client(), "b": client(calls=b"\x22" * 16)})
except pk.PackError as e:
    fails.append(f"1: clients that differ only in their upcall slots were refused: {e}")
check(compare_refuses(text=b"\x13\x00\x00\x00" * 7 + b"\x13\x00\x00\x01"), "1: a changed image text byte passed")
check(compare_refuses(ro=b"RODATA.!"), "1: a changed read-only byte passed")
check(compare_refuses(data=b"DATx"), "1: a changed data template byte passed")
check(compare_refuses(vdso=b"VDSx"), "1: a changed vDSO word passed")
check(compare_refuses(calls=b"\x11" * 24), "1: a longer upcall table passed")

# In the window: pointers to its text, to the data block and to its end. In the program: one to the image, one to itself.
SHARED = [(BASE + 0x40, BASE + PAGE), (BASE + 0x48, DATA + 0x20), (BASE + 0x400, END)]
WORDS = SHARED + [(OWN + PAGE, BASE + PAGE + 4), (OWN + PAGE + 8, OWN), (CALLS + 8, OWN + 4)]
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
check(struct.unpack_from("<QII", note, 52) == (BASE, length, END - CALLS), "3: the note's window and data block")
check(pk.named_image(packed) == (dig, BASE, length, END - CALLS), "3: the note does not read back")
check(packed.read_va(packed.ph[1][3], len(note)) == note, "3: the note is not at the address its header says")
long = pk.pack(client(words=WORDS, first=0x9000), dig, PAGE)
check(pk.named_image(pk.Elf(long)) == (dig, BASE, length, END - CALLS), "3: the note of a client with a long first segment")
check(pk.judged_end(long) == ROOM_AT + len(note) <= pk.HEAD_BYTES, "3: the note is past the bytes the kernel judges the image by")
with open(os.path.join(azos_tools.ROOT, "crates/core/image/src/image_head.rs"), encoding="utf-8") as f:
    check(f"pub const HEAD_BYTES: usize = {pk.HEAD_BYTES};" in f.read(), "3: the packer and the kernel judge by another number of bytes")
check(refused(pk.pack, client(room=len(note) - 1), dig, PAGE), "3: a client without room for the note was packed")
check(not refused(pk.pack, client(first=0x9000, noted=pk.HEAD_BYTES - 0x20), dig, PAGE), "3: a note that ends with those bytes was refused")
check(refused(pk.pack, client(first=0x9000, noted=pk.HEAD_BYTES - 0x1f), dig, PAGE), "3: a client whose own note ends too late was packed")
check(pk.relative_words(packed) == dict(WORDS[len(SHARED):]), "3: the relocations left are not the ones outside the window")
check(pk.names_image(packed) and not pk.names_image(client()), "3: a packed client is not told from a linked one")
check((pk.own_pages(client(), PAGE), pk.own_pages(packed, PAGE)) == (7, 5), "3: the pages of its own")

# 4: the same for the packed relative table (`DT_RELR`): an address and its bitmaps on both sides of the window's end.
inside = [BASE + 8 * i for i in range(0, 200, 3)]
outside = [CALLS + 8 * i for i in (0, 1, 5)]
apart = [BASE + 8 * i for i in (0, 1, 5, 62, 63, 64, 130, 400)]
check(pk.relr_places(pk.relr_encode(apart)) == apart, "4: a table with gaps does not read back")
packed = pk.Elf(pk.pack(client(table=pk.relr_encode(inside + outside)), dig, PAGE))
dyn = next(p for p in packed.ph if p[0] == pk.PT_DYNAMIC)
tag, size = struct.unpack_from("<QQ", packed.d, dyn[2] + 16)
check(tag == pk.DT_RELRSZ and pk.relr_places(packed.d[RELA_AT:RELA_AT + size]) == outside, "4: the packed table's window relocations stayed")

# 5: `far` is the same program with the image one page higher.
near, far = client(words=WORDS), client(words=WORDS, base=BASE + PAGE)
check(not refused(pk.check_apart, "a", near, far), "5: a client whose relocations tell everything was refused")
distance = lambda base: struct.pack("<QQ", 0, base - OWN)
check(refused(pk.check_apart, "a", client(words=WORDS, own=distance(BASE)), client(words=WORDS, base=BASE + PAGE, own=distance(BASE + PAGE))),
      "5: code that holds the distance to the image passed")
check(refused(pk.check_apart, "a", near, client(words=WORDS[:-1], base=BASE + PAGE)), "5: a relocation of one link only passed")
check(refused(pk.check_apart, "a", near, near), "5: two links with the image at one place passed")

# 6: three pages of the program, then the image's data block: the upcall table's page and one more.
check(image_hashes.image_layout("A.ELF", packed.d) == (0x20_0000, 0x20_3000 + END - CALLS, 0), "6: a client's span counts the hole up to the image")
check(image_hashes.image_layout("A.ELF", client().d) == (0x20_0000, END, 0), "6: another program's span changed")

# 7: x86_64 and aarch64 differ in the property and in what a pad is.
def marks_of(kind, bits):
    return struct.pack("<III4sIII4x", 4, 16, 5, b"GNU\0", kind, 4, bits)


for machine, kind, pads, other in ((0x3E, 0xC0000002, ("f30f1efa",), 0xC0000000),
                                   (0xB7, 0xC0000000, ("5f2403d5", "df2403d5", "3f2303d5", "7f2303d5"), 0xC0000002)):
    note = marks_of(kind, 1)
    head = pk.Elf(pk.sysimage_bytes(client(words=WORDS, machine=machine), PAGE, note)[0])
    kept = [head.d[p[2]:p[2] + p[5]] for p in head.ph if p[0] == pk.PT_GNU_PROPERTY]
    check(kept == [note] and pk.marked(head), f"7: the image of {machine:#x} lost its property note")
    check([p[2] for p in head.ph if p[0] == pk.PT_LOAD] == [PAGE, 2 * PAGE], "7: the property note moved the window")
    of = lambda text, own, marks: client(text=text, own=own, marks=marks, machine=machine,
                                         words=[(BASE + 0x40, BASE + PAGE), (OWN + PAGE, BASE + PAGE), (CALLS + 8, OWN)])
    for pad in map(bytes.fromhex, pads):
        whole = of(pad * 4, pad * 4, note)
        check(not refused(pk.check_pads, "a", whole, whole), f"7: {pad.hex()} was not taken for a pad of {machine:#x}")
        check(refused(pk.check_pads, "a", of(bytes(4) + pad, pad * 4, note), whole), "7: an entry of the image without a pad passed")
        check(refused(pk.check_pads, "a", of(pad * 4, bytes(4) + pad * 3, note), whole), "7: an entry of the program without a pad passed")
        for lost in (None, marks_of(kind, 2), marks_of(other, 1)):
            check(refused(pk.check_pads, "a", of(pad * 4, pad * 4, lost), whole), "7: a client that lost its mark passed")
            check(not refused(pk.check_pads, "a", of(bytes(8), bytes(16), lost), of(pad, pad, lost)), "7: a program that never had the mark was refused")

# 8: the kernel seals the pages the header names, so nothing else may lie in them.
named = [p for p in pk.Elf(pk.pack(client(words=WORDS), dig, PAGE)).ph if p[0] == pk.PT_SYSIMAGE_CALLS]
check([(p[1], p[3], p[5], p[6]) for p in named] == [(pk.PF_R, CALLS, PAGE, PAGE)], f"8: the upcall pages are not named: {named}")
check(pk.pack(client(words=WORDS), dig, PAGE)[named[0][2]:][:16] == client(words=WORDS).section(".sysimg.calls")[2], "8: the header's place in the file")
check(refused(pk.pack, client(tight=0x100), dig, PAGE), "8: a client with other data in the page of its upcall table was packed")
UPCALLS = [("main", False), ("___rust_alloc", True)]
MAIN = SHARED + [(CALLS, OWN)]


def calls_refused(words, calls=bytes(16), upcalls=UPCALLS):
    return refused(pk.check_calls, "a", client(words=words, calls=calls), upcalls)


check(not calls_refused(MAIN + [(CALLS + 8, OWN + 4)]), "8: two functions of the program were refused")
check(not calls_refused(MAIN), "8: a program without an optional function was refused")
check(calls_refused(SHARED + [(CALLS + 8, OWN + 4)]), "8: a program without a function it must have passed")
for to, what in ((OWN + PAGE, "the program's data"), (BASE + PAGE, "the image's text"), (OWN + 0x10, "the end of the program's code")):
    check(calls_refused(MAIN + [(CALLS + 8, to)]), f"8: an upcall to {what} passed")
check(calls_refused(MAIN, calls=bytes(8) + struct.pack("<Q", OWN)), "8: an upcall the kernel does not move passed")
check(calls_refused(MAIN, upcalls=UPCALLS + [("_start", False)]), "8: a table with a slot short passed")
check(not calls_refused(MAIN + [(DATA + 8, BASE + PAGE), (DATA + 16, END)]), "8: a word that names the image was refused")
check(calls_refused(MAIN + [(DATA + 8, OWN)]), "8: a writable word of the image that names the program passed")
with open(os.path.join(azos_tools.ROOT, "crates/core/image/src/image_place.rs"), encoding="utf-8") as f:
    check("pub const PT_SYSIMAGE_CALLS: u32 = 0x6000_0002;" in f.read() and pk.PT_SYSIMAGE_CALLS == 0x6000_0002, "8: the packer and the kernel name the pages apart")

for f in fails:
    print("FAIL", f)
sys.exit(1 if fails else 0)
