#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The packer of the sealed system images (Kconfig SHARED_SYSIMAGE): SYSIMG.ELF for the
programs on the leaf crates, STDIMG.ELF for the ones on `std`, in one format.

Every client of one image was linked with the same image prefix at the window
(tools/build/sysimage_link.py). This module:

  * compares that prefix across the clients byte for byte, and the image's data
    template in each client's data block (its upcall table excepted): any
    difference fails the build, it never ships a wrong image;
  * writes the image: the window's read-only and read-execute bytes as two
    `PT_LOAD` segments at the window, read-only and read-execute whatever the
    link said, nothing writable; and behind them the `DT_RELR` table of the
    window's words, which the kernel adds the image's displacement to before
    it seals the pages (program header `PT_SYSIMAGE_RELR`);
  * packs each client: the two window segments leave the file, the dynamic
    relocations that fall in the window leave its table, the section headers
    go (the linked ELF stays the symbol file), and an `AZOS` note of type
    `azos_abi::SYSIMAGE_NOTE_TYPE` naming the image (digest, base, length, bytes
    of the data block behind it) goes first among the program headers, before
    any `PT_LOAD`.

The kernel moves the image with its data block, and the program, by two
distances. `check_apart` holds two links of one client, the image at another
place in the second, to what the kernel's own relocation gives.

Canary `SYSIMAGE_PACK_NOCOMPARE=1` (environment): the compare is skipped
(`test_sysimage_pack.py` must fail).
"""
import hashlib
import os
import struct

PT_LOAD, PT_DYNAMIC, PT_NOTE, PT_PHDR, PT_GNU_STACK = 1, 2, 4, 6, 0x6474E551
PF_X, PF_W, PF_R = 1, 2, 4
DT_NULL, DT_RELA, DT_RELASZ, DT_RELACOUNT = 0, 7, 8, 0x6FFFFFF9
DT_RELRSZ, DT_RELR = 35, 36
SYSIMAGE_NOTE_TYPE = 3
# `elf_bounds::PT_SYSIMAGE_RELR`.
PT_SYSIMAGE_RELR = 0x60000001
NOTE_NAME = b"AZOS\0"
EHDR, PHDR, SHDR = "<16sHHIQQQIHHHHHH", "<IIQQQQQQ", "<IIQQQQIIQQ"


class PackError(Exception):
    pass


class Elf:
    def __init__(self, data):
        self.d = bytes(data)
        e = struct.unpack_from(EHDR, self.d, 0)
        if e[0][:4] != b"\x7fELF" or e[0][4] != 2 or e[0][5] != 1:
            raise PackError("not a little-endian ELF64")
        self.e = list(e)
        self.machine = e[2]
        phoff, phentsize, phnum = e[5], e[9], e[10]
        self.ph = [list(struct.unpack_from(PHDR, self.d, phoff + i * phentsize)) for i in range(phnum)]
        self.sections = {}
        shoff, shentsize, shnum, shstrndx = e[6], e[11], e[12], e[13]
        if shoff and shnum:
            sh = [struct.unpack_from(SHDR, self.d, shoff + i * shentsize) for i in range(shnum)]
            stro = sh[shstrndx][4]
            for s in sh:
                name = self.d[stro + s[0]:self.d.index(b"\0", stro + s[0])].decode()
                self.sections[name] = s

    def section(self, name):
        """(address, size, bytes) of a section, bytes empty for NOBITS."""
        s = self.sections.get(name)
        if s is None:
            raise PackError(f"no section {name}")
        body = b"" if s[1] == 8 else self.d[s[4]:s[4] + s[5]]
        return s[3], s[5], body

    def read_va(self, va, n):
        for p in self.ph:
            if p[0] == PT_LOAD and p[3] <= va and va + n <= p[3] + p[5]:
                return self.d[p[2] + va - p[3]:p[2] + va - p[3] + n]
        raise PackError(f"{va:#x} is not file-backed")

    def file_off(self, va):
        for p in self.ph:
            if p[0] == PT_LOAD and p[3] <= va < p[3] + p[5]:
                return p[2] + va - p[3]
        raise PackError(f"{va:#x} is not file-backed")


def window_of(elf):
    """(base, data block start, slot table length) of a linked client, from
    the sections the layout script names."""
    base = elf.section(".sysimg.rodata")[0]
    t_at, t_len, _ = elf.section(".sysimg.text")
    d_at = elf.section(".sysimg.data")[0]
    return base, t_at, t_at + t_len, d_at


def group_of(elf):
    """`[start, end)` of what moves with the image in a linked client: the window and the data block behind it."""
    at, size, _ = elf.section(".sysimg.bss")
    return elf.section(".sysimg.rodata")[0], at + size


def relative_words(elf):
    """`{address: the word there}` of each dynamic relocation of a linked client."""
    dyn = next((p for p in elf.ph if p[0] == PT_DYNAMIC), None)
    tags = {}
    for tag, val in struct.iter_unpack("<QQ", elf.d[dyn[2]:dyn[2] + dyn[5] // 16 * 16]) if dyn else ():
        if tag == DT_NULL:
            break
        tags[tag] = val
    word = lambda at: struct.unpack("<Q", elf.read_va(at, 8))[0]
    out = {}
    for at, _, addend in struct.iter_unpack("<QQQ", elf.read_va(tags[DT_RELA], tags[DT_RELASZ]) if tags.get(DT_RELASZ) else b""):
        out[at] = word(at)
        if out[at] != addend:
            raise PackError(f"the word at {at:#x} is not its relocation's addend")
    if tags.get(DT_RELRSZ):
        out.update((at, word(at)) for at in relr_places(elf.read_va(tags[DT_RELR], tags[DT_RELRSZ])))
    return out


def in_group(at, group):
    """Whether the word `at` of a client points into the image's part. The end counts: nothing of the program is there."""
    return group[0] <= at <= group[1]


def check_apart(name, one, other):
    """`one` and `other` are links of a client with the image at two places: moving `one`'s image to `other`'s place by its
    relocations alone must give `other`. What differs is an instruction or a word that holds the distance between the two."""
    group, by = group_of(one), group_of(other)[0] - group_of(one)[0]
    moved = lambda at: at + by if in_group(at, group) else at
    if not by or group_of(other)[1] - group[1] != by:
        raise PackError(f"{name}: the image is not alike in its two links")
    if {moved(at): moved(w) for at, w in relative_words(one).items()} != relative_words(other):
        raise PackError(f"{name}: the relocations of its two links are not the same")
    words = relative_words(one)
    for sec, (_, kind, flags, at, off, size, *_) in one.sections.items():
        if not flags & 2 or sec in (".relr.dyn", ".rela.dyn", ".dynsym", ".gnu.hash", ".hash"):
            continue
        there, size2, body2 = other.section(sec)
        if there != moved(at) or size2 != size:
            raise PackError(f"{name}: {sec} is at {there:#x}+{size2} when the image moves by {by:#x}, not {moved(at):#x}+{size}")
        if kind == 8:
            continue
        body = bytearray(one.d[off:off + size])
        for w, val in words.items():
            if at <= w < at + size:
                struct.pack_into("<Q", body, w - at, moved(val))
        if body != body2:
            i = next(i for i in range(size) if body[i] != body2[i])
            raise PackError(f"{name}: {sec} at {at + i:#x} holds the distance between the program and the image")


def compare(clients, slots):
    """Refuse unless every client carries the same window and data template.
    `clients` maps a name to its linked `Elf`; `slots` is the upcall table's
    byte length at the start of `.sysimg.data`."""
    if os.environ.get("SYSIMAGE_PACK_NOCOMPARE") == "1":
        return
    ref_name, ref = next(iter(clients.items()))
    want = {n: ref.section(n) for n in (".sysimg.rodata", ".sysimg.text", ".sysimg.data", ".sysimg.bss")}
    for name, elf in clients.items():
        for sec, (at, size, body) in want.items():
            got = elf.section(sec)
            if sec == ".sysimg.data":
                body, gbody = body[slots:], got[2][slots:]
            else:
                gbody = got[2]
            if got[0] != at or got[1] != size or gbody != body:
                diff = next((i for i in range(min(len(body), len(gbody))) if body[i] != gbody[i]), None)
                where = f" first at {at + diff:#x}" if diff is not None else f" ({got[0]:#x}+{got[1]} vs {at:#x}+{size})"
                raise PackError(f"{name}: {sec} differs from {ref_name}'s{where}")


def sysimage_bytes(elf, page):
    """The image's file from one linked client: a header page, the window, then the table of the window's words."""
    base, t_at, t_end, d_at = window_of(elf)
    ro_at, ro_len, ro = elf.section(".sysimg.rodata")
    _, t_len, text = elf.section(".sysimg.text")
    if ro_at != base or t_at % page or base % page or d_at < t_end:
        raise PackError("the window is not laid out as the script places it")
    end = (t_end + page - 1) & ~(page - 1)
    win = bytearray(end - base)
    win[0:ro_len] = ro
    win[t_at - base:t_at - base + t_len] = text
    group = group_of(elf)
    words = {at: w for at, w in relative_words(elf).items() if base <= at < end}
    for at, w in words.items():
        if at % 8 or at + 8 > base + ro_len or not in_group(w, group):
            raise PackError(f"the image's word at {at:#x} ({w:#x}) is not one the kernel may relocate")
    table = relr_encode(sorted(words))
    phs = [(PT_LOAD, PF_R, page, base, base, ro_len, ro_len, page),
           (PT_LOAD, PF_R | PF_X, page + t_at - base, t_at, t_at, t_len, t_len, page),
           (PT_SYSIMAGE_RELR, PF_R, page + end - base, base, base, len(table), group[1] - base, 8)]
    # Section headers in the header page (what tools/lint/size_budget.py and
    # objdump read): .rodata and .text over the two segments.
    names = b"\0.rodata\0.text\0.shstrtab\0"
    sh_at = 64 + 56 * len(phs)
    str_at = sh_at + 64 * 4
    shs = [bytes(64),
           struct.pack(SHDR, 1, 1, 2, base, page, ro_len, 0, 0, 16, 0),
           struct.pack(SHDR, 9, 1, 6, t_at, page + t_at - base, t_len, 0, 0, 4, 0),
           struct.pack(SHDR, 15, 3, 0, 0, str_at, len(names), 0, 0, 1, 0)]
    e = elf.e[:]
    e[1], e[4], e[5], e[6], e[10], e[11], e[12], e[13] = 3, 0, 64, sh_at, len(phs), 64, len(shs), 3
    head = bytearray(page)
    struct.pack_into(EHDR, head, 0, *e)
    for i, p in enumerate(phs):
        struct.pack_into(PHDR, head, 64 + 56 * i, *p)
    head[sh_at:sh_at + 64 * len(shs)] = b"".join(shs)
    head[str_at:str_at + len(names)] = names
    return bytes(head) + bytes(win) + table, base, end - base


def note_bytes(digest, base, length, data):
    desc = digest + struct.pack("<QII", base, length, data)
    return struct.pack("<III", len(NOTE_NAME), len(desc), SYSIMAGE_NOTE_TYPE) + NOTE_NAME + b"\0" * 3 + desc


def relr_places(table):
    """The addresses a `DT_RELR` table names, in its order."""
    out, at = [], None
    for (e,) in struct.iter_unpack("<Q", table):
        if not e & 1:
            out.append(e)
            at = e + 8
        elif at is None:
            raise PackError("a relative relocation bitmap comes before any address")
        else:
            out += [at + 8 * i for i in range(63) if e >> (i + 1) & 1]
            at += 8 * 63
    return out


def relr_encode(places):
    """The `DT_RELR` table of ascending 8-byte aligned addresses."""
    out, i = bytearray(), 0
    while i < len(places):
        out += struct.pack("<Q", places[i])
        at = places[i] + 8
        i += 1
        while True:
            bits = 0
            while i < len(places) and places[i] < at + 8 * 63:
                bits |= 2 << (places[i] - at) // 8
                i += 1
            if not bits:
                break
            out += struct.pack("<Q", bits | 1)
            at += 8 * 63
    return bytes(out)


def own_pages(elf, page):
    """The pages of a file's own segments: what a process of it maps besides a shared image."""
    pages = set()
    for p in elf.ph:
        if p[0] == PT_LOAD and p[6]:
            pages.update(range(p[3] // page, (p[3] + p[6] + page - 1) // page))
    return len(pages)


def named_image(elf):
    """`(digest, base, length, data)` of the image a packed client names, by the note of [`note_bytes`], or `None`."""
    head = note_bytes(bytes(32), 0, 0, 0)[:20]
    for p in elf.ph:
        if p[0] == PT_NOTE and elf.d[p[2]:p[2] + 20] == head:
            return struct.unpack_from("<32sQII", elf.d, p[2] + 20)
    return None


def names_image(elf):
    """Whether this file is a packed client."""
    return named_image(elf) is not None


def pack(elf, digest, page):
    """The shipped file of one linked client."""
    lo, end = group_of(elf)
    hi = elf.section(".sysimg.data")[0]
    d = bytearray(elf.d)
    dyn = next((p for p in elf.ph if p[0] == PT_DYNAMIC), None)
    if dyn:
        tags = {}
        for k in range(dyn[5] // 16):
            tag, val = struct.unpack_from("<QQ", d, dyn[2] + 16 * k)
            if tag == DT_NULL:
                break
            tags[tag] = (dyn[2] + 16 * k, val)
        if DT_RELA in tags and DT_RELASZ in tags:
            at, size = elf.file_off(tags[DT_RELA][1]), tags[DT_RELASZ][1]
            ents = [d[at + i:at + i + 24] for i in range(0, size, 24)]
            keep = [r for r in ents if not lo <= struct.unpack_from("<Q", r)[0] < hi]
            d[at:at + size] = b"".join(keep) + bytes(size - 24 * len(keep))
            struct.pack_into("<Q", d, tags[DT_RELASZ][0] + 8, 24 * len(keep))
            if DT_RELACOUNT in tags:
                struct.pack_into("<Q", d, tags[DT_RELACOUNT][0] + 8, len(keep))
        if DT_RELR in tags and DT_RELRSZ in tags:
            at, size = elf.file_off(tags[DT_RELR][1]), tags[DT_RELRSZ][1]
            keep = relr_encode([a for a in relr_places(d[at:at + size]) if not lo <= a < hi])
            if len(keep) > size:
                raise PackError("the packed relative relocations outgrow the linked table")
            d[at:at + size] = keep + bytes(size - len(keep))
            struct.pack_into("<Q", d, tags[DT_RELRSZ][0] + 8, len(keep))
    loads = [p for p in elf.ph if p[0] == PT_LOAD]
    if any(p[3] < hi and p[3] + p[6] > lo and not (lo <= p[3] and p[3] + p[6] <= hi) for p in loads):
        raise PackError("a program segment overlaps the window")
    kept = [p for p in loads if not lo <= p[3] < hi]
    if any(p[3] < end and p[3] + p[6] > lo and not (hi <= p[3] and p[3] + p[6] <= end) for p in kept):
        raise PackError("a segment holds bytes of the program and of the image's data block")
    note = note_bytes(digest, lo, hi - lo, end - hi)
    out = bytearray()
    moved = []
    note_at = None
    for p in kept:
        off = len(out) if p[2] else 0
        if p[2]:
            off += (p[3] - off) % page
        out += bytes(max(0, off - len(out)))
        body = bytes(d[p[2]:p[2] + p[5]])
        if p[2] == 0:
            out[0:len(body)] = body
        else:
            out += body
        moved.append((p, off))
        # Beside the headers: the kernel judges a large image from the start of its file, before it reads the rest.
        if note_at is None:
            note_at = (len(out) + 3) & ~3
            out += bytes(note_at - len(out)) + note

    def delta(p):
        for q, off in moved:
            if q[2] <= p[2] and p[2] + p[5] <= q[2] + q[5]:
                return off - q[2]
        return None

    phs = []
    for p in elf.ph:
        if p[0] == PT_LOAD:
            if lo <= p[3] < hi:
                continue
            phs.append([p[0], p[1], dict((id(q), o) for q, o in moved)[id(p)]] + p[3:])
        elif p[0] in (PT_GNU_STACK,):
            phs.append(p[:])
        elif p[0] != PT_PHDR:
            dl = delta(p)
            if dl is not None:
                phs.append([p[0], p[1], p[2] + dl] + p[3:])
    phs.insert(0, [PT_NOTE, PF_R, note_at, 0, 0, len(note), len(note), 4])
    phdr = next((p for p in elf.ph if p[0] == PT_PHDR), None)
    if phdr:
        phs.insert(0, [PT_PHDR, phdr[1], phdr[2], phdr[3], phdr[4], 56 * (len(phs) + 1), 56 * (len(phs) + 1), phdr[7]])
    if 64 + 56 * len(phs) > 64 + 56 * len(elf.ph):
        raise PackError("the packed program header table outgrows the linked one")
    e = elf.e[:]
    e[6], e[10], e[12], e[13] = 0, len(phs), 0, 0
    struct.pack_into(EHDR, out, 0, *e)
    for i in range(len(elf.ph)):
        struct.pack_into(PHDR, out, 64 + 56 * i, *([0] * 8))
    for i, p in enumerate(phs):
        struct.pack_into(PHDR, out, 64 + 56 * i, *p)
    return bytes(out)


def digest(data):
    return hashlib.sha256(data).digest()
