#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Link the sealed system images of one build and pack their clients (Kconfig
SHARED_SYSIMAGE).

    sysimage_link.py --isa <isa> --records <dir> --work <dir> --out <SYSIMG.ELF>
                     --std-out <STDIMG.ELF>
                     --window-kib <n> --page <bytes> [--crates a,b,...]
                     [--no-crypto] [--lx-core] [--static NAME,...] NAME=path ...

Every ring-3 image of the build was linked once, statically and without LTO,
through tools/build/sysimage_ld.py, which recorded the link. A program that
links `std` is a client of STDIMG.ELF, which holds the SDK's libraries; every
other one is a client of SYSIMG.ELF, which holds the leaf crates. They are two
images because both define the entry and the panic handler, and each has its own
build of `core`. For each image:

1. Census: the image crates (`--crates`, by crate name, and the crates their
   code reaches; for STDIMG.ELF, the libraries of the SDK's sysroot) and the
   symbols of theirs that some client uses. A client that links an image crate
   in another build of it (other features) stays static, by name.
2. `sysimage.o`: a relocatable link of exactly that code (`--gc-sections`
   from the census roots). Its references out of the image are a fixed set
   of upcalls (the entry `_start` or `main`, the panic handler, the allocator shims),
   each renamed to a stub at the end of the image's text that jumps through a
   slot at the start of the image's data block; any other undefined symbol
   fails the build. A weak function of the image that a program defines is an
   upcall too; a weak static that a program defines is the image's, and the
   program's copy is made weak. Its GOT-relative relocations get slots of its own.
3. Each client is linked again with `sysimage.o` and a generated layout: the
   image's read-only data and text at the window (image base + 2 MiB -
   window, the top of the program's first 2 MiB leaf span), its data block
   right after, the client's own text, read-only data and data around them.
   A client of STDIMG.ELF has the window first, one page above the image base,
   so its own code has no bound. A section `.azos.table` of the image is the
   first thing in its window.
4. tools/image/sysimage_pack.py compares the window across the clients,
   writes the image, and packs each client in place (the linked ELF stays
   in `--work` as its symbol file).

A client whose own text and read-only data do not fit below the window stays
static. With fewer than two programs on `std` there is no STDIMG.ELF and they
stay static. Prints one line per client and each image's size, and writes
`clients.tsv` in `--work`: image, client, pages of its own, pages when static.
"""
import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys

import importlib.util

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

_spec = importlib.util.spec_from_file_location("sysimage_pack", os.path.join(azos_tools.ROOT, "tools/image/sysimage_pack.py"))
pk = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pk)

# Default image crates (by crate name): the leaf crates every program links.
CRATES = ("core,alloc,compiler_builtins,azos_abi,azos_libsys,azos_rings,azos_bytepipe,azos_idl,azos_devif,"
          "azos_ualloc,azos_crypto,azos_inspect,azos_srv")
# Kept out under --no-crypto: a client that needs them keeps its own copy.
CRYPTO = ("azos_crypto,sha2,curve25519_dalek,ed25519_dalek,ed25519,chacha20poly1305,chacha20,poly1305,aes,aead,"
          "hkdf,hmac,digest,cipher,signature,subtle,zeroize,universal_hash,ctr,block_buffer,crypto_common,"
          "generic_array,typenum,inout,opaque_debug")
LX_CORE = "lx_emul,azos_lx_loader"
# Always static, whatever --static says: the component manager starts the
# system and must run when SYSIMG.ELF is missing or refused.
ALWAYS_STATIC = ("COMPMGR.ELF",)
UPCALL_SUFFIXES = ("___rust_alloc", "___rust_dealloc", "___rust_realloc", "___rust_alloc_zeroed",
                   "___rust_alloc_error_handler", "___rust_no_alloc_shim_is_unstable_v2", "rust_begin_unwind")
UPCALL_NAMES = ("_start", "main")
# Where a client of STDIMG.ELF holds its ABI note, from the image base: the
# image's entry refers to it, so every client holds it at one address.
STD_NOTE_AT = 0x400
# The span a window ends in, from the image base (kernel/src/boot/sysimage.rs `MAX_FILE`).
SPAN = 0x20_0000
# An image section of this name starts the window: a table of the image has one place, whatever follows it.
TABLE = ".azos.table"
GOT_REWRITE = {
    0xF3: ({20: 23}, 2),
    0xB7: ({311: 275, 312: 286}, 257),
    0x3E: ({9: 2, 41: 2, 42: 2}, 1),
}


def fail(msg):
    sys.stderr.write("sysimage_link: " + msg + "\n")
    sys.exit(1)


class Tools:
    def __init__(self):
        sysroot = run(["rustc", "--print", "sysroot"]).strip()
        host = next(l.split(": ", 1)[1] for l in run(["rustc", "-vV"]).splitlines() if l.startswith("host: "))
        self.bin = os.path.join(sysroot, "lib", "rustlib", host, "bin")

    def __call__(self, tool, *args):
        return run([os.path.join(self.bin, tool), *args])


def run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode:
        fail(" ".join(cmd)[:300] + "\n" + r.stderr[:3000])
    return r.stdout


def crate_of(rlib):
    base = os.path.basename(rlib)
    return base[3:].rsplit("-", 1)[0] if base.startswith("lib") and base.endswith(".rlib") else None


def is_upcall(sym):
    return sym in UPCALL_NAMES or sym.endswith(UPCALL_SUFFIXES)


def is_std(args):
    """Whether a recorded link takes `std` from the SDK's sysroot."""
    return any(crate_of(x) == "std" and sysroot_lib(x) for x in args)


def sysroot_lib(path):
    return path.endswith(".rlib") and "/lib/rustlib/" in path


def elf_members(data):
    """The offset of each ELF object of an object file or an `ar` archive."""
    if data[:4] == b"\x7fELF":
        yield 0
    if data[:8] != b"!<arch>\n":
        return
    at = 8
    while at + 60 <= len(data):
        size = int(data[at + 48:at + 58])
        if data[at + 60:at + 64] == b"\x7fELF":
            yield at + 60
        at += 60 + size + (size & 1)


def headers_of(d, at=0):
    shoff, = struct.unpack_from("<Q", d, at + 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", d, at + 0x3A)
    return [list(struct.unpack_from("<IIQQQQIIQQ", d, at + shoff + i * shentsize)) for i in range(shnum)], shstrndx


STB_GLOBAL, STB_WEAK = 1, 2
STT_OBJECT, STT_FUNC = 1, 2


def global_defs(data):
    """`(offset of the symbol, name, binding, type, size)` of each global or weak definition."""
    for at in elf_members(data):
        sh, _ = headers_of(data, at)
        for s in sh:
            if s[1] != 2:
                continue
            strings = at + sh[s[6]][4]
            for i in range(s[7], s[5] // 24):
                o = at + s[4] + 24 * i
                name, info, _, shndx, _, size = struct.unpack_from("<IBBHQQ", data, o)
                if shndx and info >> 4 in (STB_GLOBAL, STB_WEAK):
                    end = data.index(b"\0", strings + name)
                    yield o, data[strings + name:end].decode(), info >> 4, info & 15, size


def overrides(image, programs):
    """What a program defines over a weak definition of the image: `(functions, statics)`.
    `programs` maps a file to its bytes."""
    weak = {n: (t, size) for _, n, b, t, size in global_defs(image) if b == STB_WEAK}
    functions, statics = set(), set()
    for path, data in programs.items():
        for _, n, b, t, size in global_defs(data):
            if b != STB_GLOBAL or n not in weak:
                continue
            if t == STT_FUNC and weak[n][0] == STT_FUNC:
                functions.add(n)
            elif t == STT_OBJECT and weak[n] == (t, size):
                statics.add(n)
            else:
                fail(f"{path}: its {n} is not the kind or the size of the image's")
    return sorted(functions), sorted(statics)


def weakened(data, names):
    """The object or archive with its definitions of `names` weak: the image's comes first."""
    d = bytearray(data)
    for o, n, b, t, _ in global_defs(data):
        if n in names and b == STB_GLOBAL:
            d[o + 4] = STB_WEAK << 4 | t
    return bytes(d)


def call_out(data, names):
    """The object with every relocation against its own definition of a name of `names`
    (a map) pointed at the undefined symbol it maps to."""
    if not names:
        return bytes(data)
    d = bytearray(data)
    sh, _ = headers_of(d)
    at_i = next(i for i, s in enumerate(sh) if s[1] == 2)
    symtab, strtab = sh[at_i], sh[sh[at_i][6]]
    strt = bytearray(d[strtab[4]:strtab[4] + strtab[5]])
    syms = bytearray(d[symtab[4]:symtab[4] + symtab[5]])
    count = len(syms) // 24
    index = {(o - symtab[4]) // 24: n for o, n, _, _, _ in global_defs(data)}
    new = {}
    for i, n in sorted(index.items()):
        if n in names:
            new[i] = count + len(new)
            syms += struct.pack("<IBBHQQ", len(strt), STB_GLOBAL << 4, 0, 0, 0, 0)
            strt += names[n].encode() + b"\0"
    for s in sh:
        if s[1] != 4 or s[6] != at_i:
            continue
        for o in range(s[4], s[4] + s[5], 24):
            info, = struct.unpack_from("<Q", d, o + 8)
            if info >> 32 in new:
                struct.pack_into("<Q", d, o + 8, new[info >> 32] << 32 | info & 0xFFFFFFFF)
    shoff, = struct.unpack_from("<Q", d, 0x28)
    for i, blob in ((at_i, syms), (symtab[6], strt)):
        d += bytes(-len(d) % 8)
        struct.pack_into("<QQ", d, shoff + 64 * i + 24, len(d), len(blob))
        d += blob
    return bytes(d)


def got_rewrite(data):
    """The object with every GOT-relative relocation pointed at a slot of a new
    `.data.rel.ro.sysimg.got` section of its own (the link's synthetic `.got`
    is ordered by what the client references, so the image must not read it)."""
    d = bytearray(data)
    machine, = struct.unpack_from("<H", d, 18)
    got_types, abs64 = GOT_REWRITE[machine]
    shoff, = struct.unpack_from("<Q", d, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", d, 0x3A)
    sh = [list(struct.unpack_from("<IIQQQQIIQQ", d, shoff + i * shentsize)) for i in range(shnum)]
    symtab_i = next(i for i, s in enumerate(sh) if s[1] == 2)
    symtab, strtab, shstr = sh[symtab_i], sh[sh[symtab_i][6]], sh[shstrndx]
    nsyms = symtab[5] // 24
    slot = {}
    for s in sh:
        if s[1] != 4 or s[6] != symtab_i:
            continue
        for k in range(s[5] // 24):
            o = s[4] + 24 * k
            info, = struct.unpack_from("<Q", d, o + 8)
            if (info & 0xFFFFFFFF) in got_types:
                j = slot.setdefault(info >> 32, len(slot))
                struct.pack_into("<Q", d, o + 8, ((nsyms + j) << 32) | got_types[info & 0xFFFFFFFF])
    if not slot:
        return bytes(d)
    strt = bytearray(d[strtab[4]:strtab[4] + strtab[5]])
    shst = bytearray(d[shstr[4]:shstr[4] + shstr[5]])
    syms = bytearray(d[symtab[4]:symtab[4] + symtab[5]])
    relas = bytearray()
    for sym, j in sorted(slot.items(), key=lambda x: x[1]):
        syms += struct.pack("<IBBHQQ", len(strt), 0x11, 2, shnum, 8 * j, 8)
        strt += f"__sysimg_got_{j}".encode() + b"\0"
        relas += struct.pack("<QQq", 8 * j, (sym << 32) | abs64, 0)
    names = []
    for n in (".data.rel.ro.sysimg.got", ".rela.data.rel.ro.sysimg.got"):
        names.append(len(shst))
        shst += n.encode() + b"\0"
    at = {}
    for key, blob in (("got", bytes(8 * len(slot))), ("rela", relas), ("sym", syms), ("str", strt), ("shstr", shst)):
        d += bytes(-len(d) % 8)
        at[key] = len(d)
        d += blob
    symtab[4], symtab[5] = at["sym"], len(syms)
    strtab[4], strtab[5] = at["str"], len(strt)
    shstr[4], shstr[5] = at["shstr"], len(shst)
    sh.append([names[0], 1, 3, 0, at["got"], 8 * len(slot), 0, 0, 8, 0])
    sh.append([names[1], 4, 0x40, 0, at["rela"], len(relas), symtab_i, shnum, 8, 24])
    d += bytes(-len(d) % 8)
    struct.pack_into("<Q", d, 0x28, len(d))
    struct.pack_into("<H", d, 0x3C, len(sh))
    for s in sh:
        d += struct.pack("<IIQQQQIIQQ", *s)
    return bytes(d)


def stub(isa, i):
    """A jump through slot `i` of the upcall table, as linker-script data."""
    s, d = f"__sysimg_slot_{i}", f"__sysimg_d_{i}"
    if isa == "riscv64":  # auipc t1, %pcrel_hi(slot); ld t1, %pcrel_lo(t1); jr t1
        return (f"    . = ALIGN(4); __sysimg_up_{i} = .; {d} = {s} - .;\n"
                f"    LONG((((({d} + 0x800) >> 12) & 0xfffff) << 12) | 0x317)\n"
                f"    LONG((({d} & 0xfff) << 20) | 0x33303)\n"
                f"    LONG(0x00030067)\n")
    if isa == "aarch64":  # adrp x16, slot; ldr x16, [x16, :lo12:slot]; br x16
        return (f"    . = ALIGN(4); __sysimg_up_{i} = .; {d} = (({s} >> 12) - (. >> 12)) & 0x1fffff;\n"
                f"    LONG(0x90000010 | (({d} & 3) << 29) | ((({d} >> 2) & 0x7ffff) << 5))\n"
                f"    LONG(0xF9400210 | ((({s} & 0xfff) >> 3) << 10))\n"
                f"    LONG(0xD61F0200)\n")
    return f"    __sysimg_up_{i} = .; BYTE(0xff) BYTE(0x25) {d} = {s} - (. + 4); LONG({d})\n"  # jmp *slot(%rip)


def entry(isa):
    """The client's entry: a direct jump to the image's `_azos_entry`, with
    the kernel's argument registers untouched."""
    d = "__sysimg_entry_d"
    if isa == "riscv64":  # auipc t1, %hi; jalr x0, %lo(t1)
        return (f"    __sysimg_entry = .; {d} = _azos_entry - .;\n"
                f"    LONG((((({d} + 0x800) >> 12) & 0xfffff) << 12) | 0x317)\n"
                f"    LONG((({d} & 0xfff) << 20) | 0x30067)\n")
    if isa == "aarch64":  # b _azos_entry
        return f"    __sysimg_entry = .; {d} = _azos_entry - .;\n    LONG(0x14000000 | (({d} >> 2) & 0x3ffffff))\n"
    return f"    __sysimg_entry = .; BYTE(0xe9) {d} = _azos_entry - (. + 4); LONG({d})\n"  # jmp rel32


def layout(isa, image_base, base, upcalls, window_first=False):
    X = lambda *pats: "*(" + " ".join(f"EXCLUDE_FILE(*sysimage.o) {q}" for q in pats) + ")"
    P = "CONSTANT(MAXPAGESIZE)"
    slots = "".join(f"    __sysimg_slot_{i} = .; QUAD(DEFINED({u}) ? {u} : 0)\n" for i, u in enumerate(upcalls))
    stubs = "".join(stub(isa, i) for i in range(len(upcalls)))
    own_code = f"""  .dynsym : {{ *(.dynsym) }}
  .gnu.hash : {{ *(.gnu.hash) }}
  .hash : {{ *(.hash) }}
  .dynstr : {{ *(.dynstr) }}
  .rela.dyn : {{ *(.rela.dyn) }}
  .relr.dyn : {{ *(.relr.dyn) }}
  .rodata : {{ {X(".rodata", ".rodata.*", ".srodata", ".srodata.*")} }}
  .eh_frame : {{ {X(".eh_frame")} }}
  . = ALIGN({P});
  .text : {{
{entry(isa)}    {X(".text", ".text.*")}
  }}
"""
    # The load address opens a segment: the window's never holds the headers before it.
    load = f"AT({base:#x}) " if window_first else ""
    window = f"""  . = {base:#x};
  .sysimg.rodata : {load}{{
    KEEP(*sysimage.o({TABLE}))
    KEEP(*sysimage.o(.rodata .rodata.* .srodata .srodata.* .data.rel.ro .data.rel.ro.* .eh_frame))
  }}
  . = ALIGN({P});
  .sysimg.text : {{
    KEEP(*sysimage.o(.text .text.*))
{stubs}  }}
  . = ALIGN({P});
  .sysimg.data : {{
{slots}    KEEP(*sysimage.o(.data .data.* .sdata .sdata.*))
  }}
  .sysimg.bss : {{ KEEP(*sysimage.o(.bss .bss.* .sbss .sbss.* COMMON)) BYTE(0) }}
  . = ALIGN({P});
"""
    if window_first:
        head = f"""  . = {image_base + STD_NOTE_AT:#x};
  .note.azos.abi : {{ KEEP(*sysimage.o(.note.azos.abi)) *(.note.azos.abi) }}
  .note.gnu.property : {{ *(.note.gnu.property) }}
"""
        body = head + window + own_code + f"  . = ALIGN({P});\n"
        bound = f"""ASSERT(SIZEOF_HEADERS <= {STD_NOTE_AT:#x}, "the program headers reach the ABI note")
"""
    else:
        head = f"""  . = {image_base:#x} + SIZEOF_HEADERS;
  .note.azos.abi : {{ *(.note.azos.abi) }}
  .note.gnu.property : {{ *(.note.gnu.property) }}
"""
        body = head + own_code + "  __sysimg_own_end = .;\n" + window
        bound = f"""ASSERT(__sysimg_own_end <= {base:#x}, "the client's own text and read-only data reach the system-image window")
"""
    return f"""SECTIONS {{
{body}  .data.rel.ro : {{ {X(".data.rel.ro", ".data.rel.ro.*")} }}
  .dynamic : {{ *(.dynamic) }}
  .got : {{ *(.got) }}
  . = DATA_SEGMENT_RELRO_END(0, .);
  .data : {{ {X(".data", ".data.*", ".sdata", ".sdata.*")} }}
  .bss : {{ {X(".bss", ".bss.*", ".sbss", ".sbss.*", "COMMON")} }}
  .comment 0 : {{ *(.comment) }}
  .riscv.attributes 0 : {{ *(.riscv.attributes) }}
  /DISCARD/ : {{ *(.note.GNU-stack) }}
}}
{bound}"""


def read(path):
    with open(path, "rb") as f:
        return f.read()


def write(path, data):
    with open(path, "wb") as f:
        f.write(data)


def one_build_each(tools, clients, allow, report):
    """The build of each image crate that goes in. A client of another leaves `clients`.

    Builds of one image crate with other features have other symbol names and
    live side by side in the image, unless they define a symbol of the same
    name (an entry point, a `#[no_mangle]` item, or two builds of the same
    features with other codegen): then one build (the one most clients link)
    goes in, and a client of another stays static."""
    variants = {}
    for name, (_, _, args) in clients.items():
        for r in args:
            c = crate_of(r)
            if c in allow:
                variants.setdefault(c, {}).setdefault(r, []).append(name)
    chosen = []
    for c, vs in variants.items():
        if len(vs) > 1:
            plain = [{s for s in tools("llvm-nm", "--defined-only", "--extern-only", "--format=just-symbols", r).split()
                      if not s.endswith(":")} for r in vs]
            if not any(plain[i] & plain[j] for i in range(len(plain)) for j in range(i + 1, len(plain))):
                chosen += vs
                continue
        keep = max(vs, key=lambda r: (len(vs[r]), r))
        chosen.append(keep)
        for r, users in vs.items():
            if r != keep:
                for u in users:
                    if u in clients:
                        report.append(f"{u}: static (links another build of {c}: {os.path.basename(r)})")
                        del clients[u]
    return sorted(set(chosen))


def image_object(tools, clients, inputs, deny, std, work):
    """`sysimage.o` in `work`: `(its path, its upcalls, the statics programs may not define)`."""
    every = sorted({r for _, _, args in clients.values() for r in args if r.endswith(".rlib")})
    defs = {}
    # The image's own definition first: a program's copy of a crate may name the same symbol.
    for r in sorted(every, key=lambda r: r not in inputs):
        for s in tools("llvm-nm", "--defined-only", "--extern-only", "--format=just-symbols", r).split():
            if not s.endswith(":"):
                defs.setdefault(s, r)
    # What a client's link resolves: the undefined symbols of its own objects
    # and of every archive member its static link took (lld resolves a
    # member's references before it collects garbage).
    undef_of = {}
    for r in every:
        member = None
        for line in tools("llvm-nm", "-u", "--format=just-symbols", r).splitlines():
            if line.endswith(":"):
                member = line[:-1]
            elif line:
                undef_of.setdefault((r, member), set()).add(line)
    own, taken = set(), set()
    for name, (path, rec, args) in clients.items():
        for o in (x for x in args if x.endswith(".o")):
            own |= set(tools("llvm-nm", "-u", "--format=just-symbols", o).split())
        with open(os.path.join(rec, "why.tsv")) as f:
            for line in f.read().splitlines()[1:]:
                t = line.split("\t")[1]
                if t.endswith(")") and "(" in t:
                    taken.add(tuple(t[:-1].split("(", 1)))
    raw = os.path.join(work, "sysimage-raw.o")
    rootfile = os.path.join(work, "roots.ld")
    while True:
        # Members of an image crate are never taken again (the image defines
        # their symbols); a member of any other crate still is, whole.
        used = set(own) | {"_azos_entry"}
        for r, member in taken:
            if r not in inputs:
                used |= undef_of.get((r, member), set())
        roots = {s for s in used if defs.get(s) in inputs}
        with open(rootfile, "w") as f:
            f.write("".join(f"EXTERN({s})\n" for s in sorted(roots)))
        tools("rust-lld", "-flavor", "gnu", "-r", "--gc-sections", rootfile, *inputs, "-o", raw)
        undef = tools("llvm-nm", "-u", "--format=just-symbols", raw).split()
        more = sorted({defs[s] for s in undef if s in defs and defs[s] not in inputs and not is_upcall(s)})
        denied = sorted({crate_of(r) for r in more} & deny)
        if denied:
            fail("image code reaches crates kept out of it (--no-crypto): " + ", ".join(denied))
        if std and more:
            fail("the standard library reaches a program's crate: " + ", ".join(sorted(crate_of(r) for r in more)))
        if not more:
            break
        inputs = inputs + more
    with open(os.path.join(work, "inputs.txt"), "w") as f:
        f.write("\n".join(inputs) + "\n")
    bad = [s for s in undef if not is_upcall(s)]
    if bad:
        fail("the image reaches out of itself beyond the upcalls: " + ", ".join(bad[:8]))
    sections = tools("llvm-readobj", "--elf-output-style=GNU", "-S", raw)
    if ".tdata" in sections or ".tbss" in sections:
        fail("the image holds thread-local data")
    if ".init_array" in sections:
        fail("the image holds initializers no client runs")
    upcalls, functions, statics = undef, [], []
    if std:
        programs = {x: read(x) for _, _, args in clients.values() for x in args
                    if x.endswith((".o", ".rlib")) and x not in inputs}
        functions, statics = overrides(read(raw), programs)
    redef = []
    for i, u in enumerate(upcalls):
        redef += ["--redefine-sym", f"{u}=__sysimg_up_{i}"]
    obj = os.path.join(work, "sysimage.o")
    # The SDK's objects carry their bitcode for the programs that take LTO.
    tools("llvm-objcopy", "--remove-section=.llvmbc", "--remove-section=.llvmcmd", *redef, raw, obj)
    out = {f: f"__sysimg_up_{len(upcalls) + i}" for i, f in enumerate(functions)}
    write(obj, got_rewrite(call_out(read(obj), out)))
    return obj, upcalls + functions, statics


def link_image(a, tools, clients, report, work, out, inputs, deny, std):
    """One image, its clients packed: `(its bytes, its clients, its rows of clients.tsv)`."""
    os.makedirs(work, exist_ok=True)
    obj, upcalls, statics = image_object(tools, clients, inputs, deny, std, work)
    first_args = next(iter(clients.values()))[2]
    image_base = next((int(x.split("=", 1)[1], 0) for x in first_args if x.startswith("--image-base=")), None)
    if image_base is None:
        fail("the recorded link names no --image-base")
    # A std client's own code follows the window, which may be as long as the file the kernel reads.
    room = SPAN - a.page if std else a.window_kib * 1024
    base = image_base + (a.page if std else SPAN - room)
    lds = os.path.join(work, "layout.ld")
    with open(lds, "w") as f:
        f.write(layout(a.isa, image_base, base, upcalls, std))

    weak = {}
    for _, _, args in clients.values():
        for x in args:
            if statics and x not in weak and x.endswith((".o", ".rlib")) and not sysroot_lib(x):
                data = read(x)
                new = weakened(data, statics)
                if new != data:
                    weak[x] = os.path.join(work, hashlib.sha256(x.encode()).hexdigest()[:8] + "-" + os.path.basename(x))
                    write(weak[x], new)

    linked = {}
    for name, (path, rec, args) in clients.items():
        args = [weak.get(x, x) for x in args]
        elf = os.path.join(a.work, name + ".elf")
        args[args.index("-o") + 1] = elf
        first = next(k for k, x in enumerate(args) if x.endswith(".o"))
        # The window is laid out in pages of the one kernel that maps it, so its clients are too.
        args = args[:first] + [obj] + args[first:] + ["-e", "__sysimg_entry", "-T", lds, f"-zmax-page-size={a.page}", "--orphan-handling=warn"]
        r = subprocess.run([os.path.join(tools.bin, "rust-lld")] + args, capture_output=True, text=True)
        orphans = [l for l in r.stderr.splitlines() if "is being placed in" in l
                   and not any(f"(.{t}) is" in l for t in ("symtab", "shstrtab", "strtab"))]
        if orphans:
            fail(f"{name}: sections the layout does not place: " + "; ".join(orphans[:6]))
        if r.returncode:
            if "reach the system-image window" in r.stderr:
                report.append(f"{name}: static (its own text and read-only data do not fit below the window)")
                continue
            fail(f"{name}: relink failed\n" + r.stderr[:3000])
        linked[name] = pk.Elf(read(elf))
    if len(linked) < 2:
        fail("fewer than two clients linked")
    try:
        pk.compare(linked, 8 * len(upcalls))
        img, base, length = pk.sysimage_bytes(next(iter(linked.values())), a.page)
        if length > room:
            fail(f"{os.path.basename(out)} needs {length} bytes, the window holds {room // 1024} KiB" + ("" if std else " (SYSIMAGE_WINDOW_KIB)"))
        dig = pk.digest(img)
        rows = []
        for name, elf in linked.items():
            for i, u in enumerate(upcalls):
                if u in UPCALL_NAMES or u.endswith("rust_begin_unwind"):
                    slot = elf.read_va(elf.section(".sysimg.data")[0] + 8 * i, 8)
                    if slot == bytes(8):
                        fail(f"{name}: its {u} upcall resolves to nothing")
            packed = pk.pack(elf, dig, base, length, a.page)
            write(clients[name][0], packed)
            with open(os.path.join(clients[name][1], "packed.sha256"), "w") as f:
                f.write(pk.digest(packed).hex() + "\n")
            pages, alone = (pk.own_pages(e, a.page) for e in (pk.Elf(packed), pk.Elf(read(os.path.join(clients[name][1], "static.elf")))))
            rows.append(f"{os.path.basename(out)}\t{name}\t{pages}\t{alone}\n")
            report.append(f"{name}: client ({len(packed)} bytes, {pages} pages of its own, {alone} static)")
    except pk.PackError as e:
        fail(str(e))
    report.append(f"{os.path.basename(out)}: {length} bytes at {base:#x}, {len(linked)} clients, "
                  f"{len(upcalls)} upcalls, sha256 {dig.hex()[:16]}")
    return img, linked, rows


def loaded(data):
    """The loaded bytes of an ELF. The headers are in the first segment, and a
    strip rewrites the section-table fields and the offsets of unloaded
    segments; nothing else a strip touches is loaded."""
    e = pk.Elf(data)
    head = e.e[5] + e.e[9] * e.e[10]
    return [(p[3], data[max(p[2], head):p[2] + p[5]]) for p in e.ph if p[0] == pk.PT_LOAD]


def recorded(records):
    """`(the record of each digest, the records of each binary name)`."""
    by_digest = {}
    for target in os.listdir(records) if os.path.isdir(records) else []:
        for name in os.listdir(os.path.join(records, target)):
            d = os.path.join(records, target, name)
            for key in ("out.sha256", "packed.sha256"):
                try:
                    with open(os.path.join(d, key)) as f:
                        by_digest[f.read().strip()] = d
                except OSError:
                    pass
    by_stem = {}
    for d in set(by_digest.values()):
        by_stem.setdefault(os.path.basename(d), []).append(d)
    return by_digest, by_stem


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--isa", required=True, choices=("riscv64", "aarch64", "x86_64"))
    ap.add_argument("--records", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--std-out", required=True)
    ap.add_argument("--window-kib", required=True, type=int)
    ap.add_argument("--page", required=True, type=int)
    ap.add_argument("--crates", default=CRATES)
    ap.add_argument("--static", default="")
    ap.add_argument("--no-crypto", action="store_true")
    ap.add_argument("--lx-core", action="store_true")
    ap.add_argument("images", nargs="+")
    a = ap.parse_args()
    tools = Tools()
    os.makedirs(a.work, exist_ok=True)
    allow = set(c for c in a.crates.split(",") if c)
    deny = set(CRYPTO.split(",")) if a.no_crypto else set()
    allow = (allow | (set(LX_CORE.split(",")) if a.lx_core else set())) - deny
    static = set(n.strip() for n in a.static.strip('"').split(",") if n.strip()) | set(ALWAYS_STATIC)

    # Each shipped ELF to its recorded link, by the digest the link wrote.
    recs, by_stem = recorded(a.records)
    leaf, std, report, record_of = {}, {}, [], {}
    for pair in a.images:
        name, path = pair.split("=", 1)
        data = read(path)
        rec = recs.get(pk.digest(data).hex())
        if rec is None:
            # A copy the build stripped after the link: the same loaded bytes.
            stem = os.path.basename(path).rsplit(".", 1)[0]
            for d in by_stem.get(stem, []):
                if loaded(read(os.path.join(d, "static.elf"))) == loaded(data):
                    rec = d
        record_of[name] = (path, rec)
        if name in static or name.split(".")[0] in static:
            report.append(f"{name}: static (SYSIMAGE_STATIC)")
        elif rec is None:
            report.append(f"{name}: static (not a recorded Rust link)")
        else:
            with open(os.path.join(rec, "link.json")) as f:
                args = json.load(f)
            (std if is_std(args) else leaf)[name] = (path, rec, args)

    leaf_inputs = one_build_each(tools, leaf, allow, report)
    if len(leaf) < 2:
        fail("fewer than two clients: " + "; ".join(report))
    if len(std) < 2:
        report += [f"{name}: static (no second program on std)" for name in std]
        std = {}
    img, linked, rows = link_image(a, tools, leaf, report, a.work, a.out, leaf_inputs, deny, False)
    std_img = None
    if std:
        libs = {r for _, _, args in std.values() for r in args if sysroot_lib(r)}
        denied = sorted({crate_of(r) for r in libs} & deny)
        if denied:
            fail("the SDK holds crates kept out of the image (--no-crypto): " + ", ".join(denied))
        std_img, more, std_rows = link_image(a, tools, std, report, os.path.join(a.work, "std"), a.std_out, sorted(libs), deny, True)
        linked.update(more)
        rows += std_rows

    # A file an earlier run packed and this one leaves static would still name the earlier image, which the kernel refuses.
    for name, (path, rec) in record_of.items():
        if name in linked:
            continue
        stale = pk.names_image(pk.Elf(read(path)))
        if stale and rec is None:
            fail(f"{name}: packed for an earlier image and its link is not recorded: build it again")
        if stale:
            shutil.copyfile(os.path.join(rec, "static.elf"), path)
            report.append(f"{name}: static again")
    with open(os.path.join(a.work, "clients.tsv"), "w") as f:
        f.write("".join(rows))
    if std_img:
        write(a.std_out, std_img)
    elif os.path.exists(a.std_out):
        os.remove(a.std_out)
    # Last: make takes this file for the whole step.
    write(a.out, img)
    for line in report:
        print("[SYSIMG] " + line)


if __name__ == "__main__":
    main()
