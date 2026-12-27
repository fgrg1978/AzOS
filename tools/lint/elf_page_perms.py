#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""No user ELF maps read-only data executable.

Five checks per image, at the page size the kernel maps (`--page`; 4096 by
default). The segments of an aarch64 image are laid out for every granule, so
they are checked at 64 KiB whatever `--page` says, but for a client of the
system image, which only the kernel that maps that image runs:

  * no page is touched by two PT_LOAD segments mapped differently. The
    kernel loader maps each page with the permissions of its own segment and
    refuses an image in which two segments with different mapped permissions
    (read-only, read-execute, read-write: `elf_bounds::seg_perms`) share one;
  * no executable PT_LOAD maps the ELF or program headers: the loader refuses
    that too (`elf_bounds::check_exec_headers`, Kconfig
    ELF_REFUSE_EXEC_HEADERS). It is what a layout that folds `.rodata` into
    the text segment looks like from the program headers alone (lld
    `--no-rosegment`, GNU ld without `-z separate-code`);
  * no allocated, non-executable section (`.rodata`, `.data`, ...) lies inside
    an executable PT_LOAD. The section headers say what the loader cannot
    see: a script that keeps the headers out of the text segment and still
    puts `.rodata` in it (GNU ld without PHDRS). The loader never reads the
    section headers (a streamed exec has only the program headers), so this
    check lives here, on every built image.

  * no PT_LOAD is aligned (`p_align`) below that page: the loader refuses it
    (`elf_bounds::check_align`).
  * the PT_GNU_RELRO of a native image (one with the AZOS ABI note) ends on the
    `--page` page, the granule the image was built for on aarch64 too: the kernel
    seals only whole pages of it (`elf_bounds::relro_range`), so a range that
    stops short of the page leaves its tail writable. A foreign image is not
    looked at: it seals its own RELRO.

The lint names each image so a linker change that brings any of these back
is named here instead of as an exec refused at boot (or not refused at all).

  elf_page_perms.py [--page N] ELF...  exit 1 and name each finding
  elf_page_perms.py --mixed-only ELF...  check kernel PT_LOAD page permissions
  elf_page_perms.py --covered ELF...  a kernel image: every byte of
      [_text_start, _rodata_end) lies in a file-backed section
  elf_page_perms.py --self-test        each check finds its crafted image
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../image"))
import sysimage_pack  # noqa: E402

PAGE = 4096
EM_AARCH64 = 0xB7
# The largest aarch64 granule: what sdk/targets/aarch64-unknown-azos.json links for.
AARCH64_PAGE = 65536


def perms(flags):
    return "RW" if flags & 2 else ("RX" if flags & 1 else "R")


def loads(data):
    """[(p_flags, p_offset, p_vaddr, p_filesz, p_memsz)] of the non-empty
    PT_LOADs; None when `data` is not a 64-bit little-endian ELF."""
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return None
    phoff, = struct.unpack_from("<Q", data, 32)
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    out = []
    for i in range(phnum):
        p_type, p_flags, off, vaddr, _pa, filesz, memsz, _al = struct.unpack_from(
            "<IIQQQQQQ", data, phoff + i * phentsize)
        if p_type == 1 and memsz:
            out.append((p_flags, off, vaddr, filesz, memsz))
    return out


def mixed_pages(data, page=PAGE):
    """[(page, {perms})] for each page two differently mapped segments touch;
    None when `data` is not a 64-bit little-endian ELF."""
    segs = loads(data)
    if segs is None:
        return None
    pages = {}
    for p_flags, _off, vaddr, _fs, memsz in segs:
        for pg in range(vaddr // page, (vaddr + memsz + page - 1) // page):
            pages.setdefault(pg, set()).add(perms(p_flags))
    return [(p * page, sorted(v)) for p, v in sorted(pages.items()) if len(v) > 1]


def executable(p_flags):
    """Mapped executable by the loader (`seg_perms`: writable wins)."""
    return p_flags & 1 and not p_flags & 2


def exec_headers(data):
    """[vaddr] of each executable PT_LOAD whose file range holds a byte of the
    ELF header or the program header table."""
    segs = loads(data) or []
    phoff, = struct.unpack_from("<Q", data, 32)
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    end = max(64, phoff + phentsize * phnum)
    return [va for f, off, va, fs, _ms in segs if executable(f) and fs and off < end]


def exec_data_sections(data):
    """[(name, addr)] of each SHF_ALLOC section without SHF_EXECINSTR that
    overlaps an executable PT_LOAD; [] when there are no section headers."""
    segs = [s for s in (loads(data) or []) if executable(s[0])]
    shoff, = struct.unpack_from("<Q", data, 40)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 58)
    if not shoff or not shnum or shstrndx >= shnum:
        return []
    stroff, = struct.unpack_from("<Q", data, shoff + shstrndx * shentsize + 24)
    out = []
    for i in range(shnum):
        name, _t, flags, addr, _off, size = struct.unpack_from(
            "<IIQQQQ", data, shoff + i * shentsize)
        if not flags & 2 or flags & 4 or not size:
            continue
        if any(addr < va + ms and va < addr + size for _f, _o, va, _fs, ms in segs):
            nm = data[stroff + name:data.index(b"\0", stroff + name)].decode()
            out.append((nm, addr))
    return out


PT_NOTE = 4
PT_GNU_RELRO = 0x6474E552
ABI_NOTE_NAME = b"AZOS\0"
# `azos_abi::ABI_NOTE_TYPE`. The kernel runs no image whose ABI note has the type from before ABI 1.0.
ABI_NOTE_TYPE = 2


def azos_notes(data):
    """The types of the image's AZOS notes."""
    out = set()
    phoff, = struct.unpack_from("<Q", data, 32)
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    for i in range(phnum):
        p_type, _fl, off, _va, _pa, filesz, _ms, _al = struct.unpack_from(
            "<IIQQQQQQ", data, phoff + i * phentsize)
        if p_type != PT_NOTE:
            continue
        at, end = off, off + filesz
        while at + 12 <= end:
            namesz, descsz, ty = struct.unpack_from("<III", data, at)
            name = data[at + 12:at + 12 + namesz]
            if name == ABI_NOTE_NAME:
                out.add(ty)
            at += 12 + ((namesz + 3) & ~3) + ((descsz + 3) & ~3)
    return out


def is_native(data):
    """The image carries the AZOS ABI note: a native image (a Linux program has none)."""
    return ABI_NOTE_TYPE in azos_notes(data)


def relro_gaps(data, page=PAGE):
    """[end] of each PT_GNU_RELRO of a native image whose end is not on a page."""
    if not is_native(data):
        return []
    phoff, = struct.unpack_from("<Q", data, 32)
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    out = []
    for i in range(phnum):
        p_type, _fl, _off, vaddr, _pa, _fs, memsz, _al = struct.unpack_from(
            "<IIQQQQQQ", data, phoff + i * phentsize)
        if p_type == PT_GNU_RELRO and memsz and (vaddr + memsz) % page:
            out.append(vaddr + memsz)
    return out


def section_headers(data):
    """[(name offset, type, flags, addr, offset, size, link)] of each section."""
    shoff, = struct.unpack_from("<Q", data, 40)
    shentsize, shnum = struct.unpack_from("<HH", data, 58)
    return [struct.unpack_from("<IIQQQQI", data, shoff + i * shentsize)
            for i in range(shnum)] if shoff else []


def symbols(data, wanted):
    """{name: value} of the defined symbols named in `wanted`."""
    out, heads = {}, section_headers(data)
    for _n, kind, _f, _a, off, size, link in heads:
        if kind != 2 or link >= len(heads):  # SHT_SYMTAB
            continue
        stroff = heads[link][4]
        for at in range(off, off + size, 24):
            name, _info, _other, shndx, value, _size = struct.unpack_from("<IBBHQQ", data, at)
            text = data[stroff + name:data.index(b"\0", stroff + name)].decode("ascii", "replace")
            if shndx and text in wanted:
                out[text] = value
    return out


def uncovered(data, lo, hi):
    """[(start, end)] of the ranges of [lo, hi) no allocated section with bytes
    in the file holds: padding there is the loader's, not the image's."""
    held = sorted((a, a + n) for _n, kind, flags, a, _o, n, _l in section_headers(data)
                  if flags & 2 and kind != 8 and n)  # SHF_ALLOC, not SHT_NOBITS
    out, at = [], lo
    for start, end in held:
        if start >= hi:
            break
        if start > at:
            out.append((at, start))
        at = max(at, end)
    if at < hi:
        out.append((at, hi))
    return out


def coverage_findings(data):
    """The gaps of [_text_start, _rodata_end) as lines."""
    if loads(data) is None:
        return ["expected a 64-bit little-endian ELF"]
    at = symbols(data, ("_text_start", "_rodata_end"))
    if len(at) != 2 or at["_text_start"] >= at["_rodata_end"]:
        return ["_text_start and _rodata_end do not bound a range"]
    return [f"{a:#x}..{b:#x} is in no file-backed section"
            for a, b in uncovered(data, at["_text_start"], at["_rodata_end"])]


def under_aligned(data, page):
    """[(vaddr, p_align)] of each non-empty PT_LOAD aligned below `page`."""
    phoff, = struct.unpack_from("<Q", data, 32)
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    phs = (struct.unpack_from("<IIQQQQQQ", data, phoff + i * phentsize) for i in range(phnum))
    return [(p[3], p[7]) for p in phs if p[0] == 1 and p[6] and p[7] < page]


def sysimage_client(data):
    """Does a note of the image name the system image it runs on (tools/image/sysimage_pack.py)?"""
    head = sysimage_pack.note_bytes(bytes(32), 0, 0, 0)[:12 + len(sysimage_pack.NOTE_NAME)]
    phoff, = struct.unpack_from("<Q", data, 32)
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    for i in range(phnum):
        p_type, _f, off, _va, _pa, filesz = struct.unpack_from("<IIQQQQ", data, phoff + i * phentsize)
        if p_type == 4 and head in data[off:off + filesz]:
            return True
    return False


def findings(data, page=PAGE, *, mixed_only=False):
    """Each check's findings as lines; None when not a 64-bit LE ELF."""
    if loads(data) is None:
        return None
    sealed = page
    if not mixed_only and struct.unpack_from("<H", data, 18)[0] == EM_AARCH64 and not sysimage_client(data):
        page = AARCH64_PAGE
    mixed = mixed_pages(data, page)
    out = [f"page {p:#x} mapped {'+'.join(w)}" for p, w in mixed]
    if mixed_only:
        return out
    out += [f"segment at {va:#x} is aligned to {al:#x}, below the {page:#x} page" for va, al in under_aligned(data, page)]
    out += [f"executable segment at {va:#x} maps the ELF headers" for va in exec_headers(data)]
    out += [f"{nm} at {a:#x} lies in an executable segment" for nm, a in exec_data_sections(data)]
    out += [f"RELRO ends at {e:#x}, short of the page: its tail stays writable" for e in relro_gaps(data, sealed)]
    return out


def crafted(text_end, ro_start, text_off=0x1000, sections=()):
    """A header with an RX segment ending at `text_end` and an R one at
    `ro_start`, the RX one at file offset `text_off`; `sections`:
    [(name, flags, addr, size)] section headers."""
    names = b"\0" + b"".join(n.encode() + b"\0" for n, *_ in sections) + b".shstrtab\0"
    nsec = len(sections) + 2 if sections else 0
    hdr = bytearray(64 + 2 * 56 + len(names) + nsec * 64)
    hdr[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<Q", hdr, 32, 64)
    struct.pack_into("<HH", hdr, 54, 56, 2)
    struct.pack_into("<IIQQQQQQ", hdr, 64, 1, 5, text_off, 0x10000, 0x10000, text_end - 0x10000,
                     text_end - 0x10000, PAGE)
    struct.pack_into("<IIQQQQQQ", hdr, 120, 1, 4, 0x2000, ro_start, ro_start, 0x40, 0x40, PAGE)
    if sections:
        stro = 64 + 2 * 56
        hdr[stro:stro + len(names)] = names
        sh = stro + len(names)
        struct.pack_into("<Q", hdr, 40, sh)
        struct.pack_into("<HHH", hdr, 58, 64, nsec, nsec - 1)
        pos = 1
        for i, (n, flags, addr, size) in enumerate(sections, 1):
            struct.pack_into("<IIQQQQ", hdr, sh + i * 64, pos, 1, flags, addr, 0, size)
            pos += len(n) + 1
        struct.pack_into("<IIQQQQ", hdr, sh + (nsec - 1) * 64, pos, 3, 0, 0, stro, len(names))
    return bytes(hdr)


def with_relro(end, native=True, ro_start=0x11850):
    """`crafted` plus a PT_GNU_RELRO ending at `end` and, when `native`, a PT_NOTE with the AZOS ABI note."""
    base = bytearray(crafted(0x10850, ro_start))
    note = struct.pack("<III", len(ABI_NOTE_NAME), 4, 2) + ABI_NOTE_NAME + b"\0\0\0" + b"\0" * 4
    if not native:
        note = struct.pack("<III", 4, 4, 2) + b"GNU\0" + b"\0" * 4
    hdr = bytearray(64 + 4 * 56)
    hdr[:64] = base[:64]
    struct.pack_into("<HH", hdr, 54, 56, 4)
    hdr[64:176] = base[64:176]
    struct.pack_into("<IIQQQQQQ", hdr, 176, PT_GNU_RELRO, 4, 0, 0x20000, 0x20000, 0, end - 0x20000, 1)
    struct.pack_into("<IIQQQQQQ", hdr, 232, PT_NOTE, 4, len(hdr), 0, 0, len(note), len(note), 4)
    return bytes(hdr) + note


def self_test():
    shared = mixed_pages(crafted(0x10850, 0x10850))
    split = mixed_pages(crafted(0x10850, 0x11850))
    if shared != [(0x10000, ["R", "RX"])] or split != []:
        print(f"self-test: shared page read {shared}, split layout read {split}")
        return 1
    # The same split layout is mixed at a 16 KiB page.
    if mixed_pages(crafted(0x10850, 0x11850), 16384) != [(0x10000, ["R", "RX"])]:
        print("self-test: a 16 KiB page shared by RX and R was not found")
        return 1
    # `--no-rosegment`: the text segment starts at file offset 0.
    if exec_headers(crafted(0x10850, 0x11850, text_off=0)) != [0x10000] \
            or exec_headers(crafted(0x10850, 0x11850)) != []:
        print("self-test: an executable segment over the ELF headers was not found")
        return 1
    ro_in_text = crafted(0x10850, 0x11850, sections=[(".text", 6, 0x10000, 0x800),
                                                     (".rodata", 2, 0x10800, 0x50)])
    ro_apart = crafted(0x10850, 0x11850, sections=[(".text", 6, 0x10000, 0x850),
                                                   (".rodata", 2, 0x11850, 0x40)])
    if exec_data_sections(ro_in_text) != [(".rodata", 0x10800)] or exec_data_sections(ro_apart) != []:
        print(f"self-test: .rodata in the text segment read {exec_data_sections(ro_in_text)}, "
              f"apart read {exec_data_sections(ro_apart)}")
        return 1
    holed = uncovered(ro_apart, 0x10000, 0x11890)
    if holed != [(0x10850, 0x11850)] or uncovered(ro_apart, 0x10000, 0x10850) != []:
        print(f"self-test: the hole between two sections read {holed}")
        return 1
    if not coverage_findings(ro_apart):
        print("self-test: an image without the two bounds passed as covered")
        return 1
    # Linked for 4 KiB: enough for a 4 KiB kernel, not for an aarch64 image, which every granule runs.
    apart = bytearray(crafted(0x10850, 0x21850))
    if findings(bytes(apart)) != [] or len(findings(bytes(apart), 16384)) != 2:
        print(f"self-test: alignment read {findings(bytes(apart))} at 4 KiB, {findings(bytes(apart), 16384)} at 16 KiB")
        return 1
    struct.pack_into("<H", apart, 18, EM_AARCH64)
    if len(findings(bytes(apart))) != 2:
        print(f"self-test: an aarch64 image linked for 4 KiB read {findings(bytes(apart))}")
        return 1
    for ph in (64, 120):
        struct.pack_into("<Q", apart, ph + 48, AARCH64_PAGE)
    if findings(bytes(apart)) != []:
        print(f"self-test: an aarch64 image linked for 64 KiB read {findings(bytes(apart))}")
        return 1
    # The second header as the note of a system-image client: held to its own kernel's page.
    note = sysimage_pack.note_bytes(bytes(32), 0x10000, 0x1000, 0x1000)
    struct.pack_into("<IIQQQQQQ", apart, 120, 4, 4, len(apart), 0, 0, len(note), len(note), 4)
    struct.pack_into("<Q", apart, 64 + 48, PAGE)
    if findings(bytes(apart) + note) != []:
        print(f"self-test: a system-image client read {findings(bytes(apart) + note)}")
        return 1
    if relro_gaps(with_relro(0x21000)) != [] or relro_gaps(with_relro(0x20800)) != [0x20800]:
        print(f"self-test: RELRO end read {relro_gaps(with_relro(0x21000))} and {relro_gaps(with_relro(0x20800))}")
        return 1
    if relro_gaps(with_relro(0x20800, native=False)) != [] or relro_gaps(with_relro(0x20800), 0x800) != []:
        print("self-test: a foreign image, or a RELRO on a 2 KiB page, was reported")
        return 1
    # An aarch64 image built for 4 KiB: segments on 64 KiB, its RELRO sealed on the granule it was built for.
    a64 = bytearray(with_relro(0x31000, ro_start=0x21850))
    struct.pack_into("<H", a64, 18, EM_AARCH64)
    for ph in (64, 120):
        struct.pack_into("<Q", a64, ph + 48, AARCH64_PAGE)
    if findings(bytes(a64)) != [] or len(findings(bytes(a64), 16384)) != 1:
        print(f"self-test: an aarch64 RELRO on 4 KiB read {findings(bytes(a64))}, at 16 KiB {findings(bytes(a64), 16384)}")
        return 1
    return 0


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    covered = argv[:1] == ["--covered"]
    if covered:
        argv = argv[1:]
    mixed_only = argv[:1] == ["--mixed-only"]
    if mixed_only:
        argv = argv[1:]
    page = PAGE
    if argv[:1] == ["--page"]:
        page = int(argv[1])
        argv = argv[2:]
    bad = 0
    for path in argv:
        with open(path, "rb") as f:
            data = f.read()
        found = coverage_findings(data) if covered else findings(data, page, mixed_only=mixed_only)
        if found is None and mixed_only:
            found = ["expected a 64-bit little-endian ELF"]
        if found:
            bad += 1
            for line in found[:3]:
                print(f"{path}: {line}")
    if not argv:
        print("no ELF named")
        return 1
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
