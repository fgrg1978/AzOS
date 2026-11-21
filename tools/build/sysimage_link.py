#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Link the sealed system image of one build and pack its clients (Kconfig
SHARED_SYSIMAGE).

    sysimage_link.py --isa <isa> --records <dir> --work <dir> --out <SYSIMG.ELF>
                     --window-kib <n> --page <bytes> [--crates a,b,...]
                     [--no-crypto] [--lx-core] [--static NAME,...] NAME=path ...

Every ring-3 image of the build was linked once, statically and without LTO,
through tools/build/sysimage_ld.py, which recorded the link. Then:

1. Census: the image crates (`--crates`, by crate name, and the crates their
   code reaches) and the symbols of theirs that some client uses. A client
   that links an image crate in another build of it (other features) stays
   static, by name.
2. `sysimage.o`: a relocatable link of exactly that code (`--gc-sections`
   from the census roots). Its references out of the image are a fixed set
   of upcalls (the entry `_start`, the panic handler, the allocator shims),
   each renamed to a stub at the end of the image's text that jumps through a
   slot at the start of the image's data block; any other undefined symbol
   fails the build. Its GOT-relative relocations get slots of its own.
3. Each client is linked again with `sysimage.o` and a generated layout: the
   image's read-only data and text at the window (image base + 2 MiB -
   window, the top of the program's first 2 MiB leaf span), its data block
   right after, the client's own text, read-only data and data around them.
4. tools/image/sysimage_pack.py compares the window across the clients,
   writes SYSIMG.ELF, and packs each client in place (the linked ELF stays
   in `--work` as its symbol file).

A client whose own text and read-only data do not fit below the window stays
static. Prints one line per client and the image's size.
"""
import argparse
import json
import os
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
UPCALL_NAMES = ("_start",)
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


def layout(isa, image_base, base, upcalls):
    X = lambda *pats: "*(" + " ".join(f"EXCLUDE_FILE(*sysimage.o) {q}" for q in pats) + ")"
    P = "CONSTANT(MAXPAGESIZE)"
    slots = "".join(f"    __sysimg_slot_{i} = .; QUAD(DEFINED({u}) ? {u} : 0)\n" for i, u in enumerate(upcalls))
    stubs = "".join(stub(isa, i) for i in range(len(upcalls)))
    return f"""SECTIONS {{
  . = {image_base:#x} + SIZEOF_HEADERS;
  .note.azos.abi : {{ *(.note.azos.abi) }}
  .note.gnu.property : {{ *(.note.gnu.property) }}
  .dynsym : {{ *(.dynsym) }}
  .gnu.hash : {{ *(.gnu.hash) }}
  .hash : {{ *(.hash) }}
  .dynstr : {{ *(.dynstr) }}
  .rela.dyn : {{ *(.rela.dyn) }}
  .rodata : {{ {X(".rodata", ".rodata.*", ".srodata", ".srodata.*")} }}
  .eh_frame : {{ {X(".eh_frame")} }}
  . = ALIGN({P});
  .text : {{
{entry(isa)}    {X(".text", ".text.*")}
  }}
  __sysimg_own_end = .;
  . = {base:#x};
  .sysimg.rodata : {{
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
  .got : {{ *(.got) }}
  .data : {{ {X(".data", ".data.*", ".sdata", ".sdata.*")} }}
  .data.rel.ro : {{ {X(".data.rel.ro", ".data.rel.ro.*")} }}
  .dynamic : {{ *(.dynamic) }}
  .bss : {{ {X(".bss", ".bss.*", ".sbss", ".sbss.*", "COMMON")} }}
  .comment 0 : {{ *(.comment) }}
  .riscv.attributes 0 : {{ *(.riscv.attributes) }}
  /DISCARD/ : {{ *(.note.GNU-stack) }}
}}
ASSERT(__sysimg_own_end <= {base:#x}, "the client's own text and read-only data reach the system-image window")
"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--isa", required=True, choices=("riscv64", "aarch64", "x86_64"))
    ap.add_argument("--records", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--out", required=True)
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
    recs = {}
    for target in os.listdir(a.records) if os.path.isdir(a.records) else []:
        for name in os.listdir(os.path.join(a.records, target)):
            d = os.path.join(a.records, target, name)
            for key in ("out.sha256", "packed.sha256"):
                try:
                    with open(os.path.join(d, key)) as f:
                        recs[f.read().strip()] = d
                except OSError:
                    pass
    by_stem = {}
    for d in set(recs.values()):
        by_stem.setdefault(os.path.basename(d), []).append(d)

    def loaded(data):
        # The headers are in the first segment, and a strip rewrites the
        # section-table fields and the offsets of unloaded segments; nothing
        # else a strip touches is loaded.
        e = pk.Elf(data)
        head = e.e[5] + e.e[9] * e.e[10]
        return [(p[3], data[max(p[2], head):p[2] + p[5]]) for p in e.ph if p[0] == pk.PT_LOAD]

    clients, report = {}, []
    for pair in a.images:
        name, path = pair.split("=", 1)
        with open(path, "rb") as f:
            data = f.read()
        rec = recs.get(pk.digest(data).hex())
        if rec is None:
            # A copy the build stripped after the link: the same loaded bytes.
            stem = os.path.basename(path).rsplit(".", 1)[0]
            for d in by_stem.get(stem, []):
                with open(os.path.join(d, "static.elf"), "rb") as f:
                    if loaded(f.read()) == loaded(data):
                        rec = d
        if name in static or name.split(".")[0] in static:
            report.append(f"{name}: static (SYSIMAGE_STATIC)")
        elif rec is None:
            report.append(f"{name}: static (not a recorded Rust link)")
        else:
            clients[name] = (path, rec, json.load(open(os.path.join(rec, "link.json"))))

    # Builds of one image crate with other features have other symbol names
    # and live side by side in the image, unless they define a symbol of the
    # same name (an entry point, a `#[no_mangle]` item, or two builds of the
    # same features with other codegen): then one build (the one most clients
    # link) goes in, and a client of another stays static.
    variants = {}
    for name, (_, _, args) in clients.items():
        for r in args:
            c = crate_of(r)
            if c in allow:
                variants.setdefault(c, {}).setdefault(r, []).append(name)
    chosen = {}
    for c, vs in variants.items():
        if len(vs) > 1:
            plain = [{s for s in tools("llvm-nm", "--defined-only", "--extern-only", "--format=just-symbols", r).split()
                      if not s.endswith(":")} for r in vs]
            if not any(plain[i] & plain[j] for i in range(len(plain)) for j in range(i + 1, len(plain))):
                for r in vs:
                    chosen[(c, r)] = r
                continue
        keep = max(vs, key=lambda r: (len(vs[r]), r))
        chosen[(c, keep)] = keep
        for r, users in vs.items():
            if r != keep:
                for u in users:
                    if u in clients:
                        report.append(f"{u}: static (links another build of {c}: {os.path.basename(r)})")
                        del clients[u]
    if len(clients) < 2:
        fail("fewer than two clients: " + "; ".join(report))

    # Census: image-crate symbols a client defines from an image crate or references.
    every = sorted({r for _, _, args in clients.values() for r in args if r.endswith(".rlib")})
    defs = {}
    for r in every:
        for s in tools("llvm-nm", "--defined-only", "--extern-only", "--format=just-symbols", r).split():
            if not s.endswith(":"):
                defs.setdefault(s, r)
    inputs = sorted(chosen.values())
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
    raw = os.path.join(a.work, "sysimage-raw.o")
    rootfile = os.path.join(a.work, "roots.ld")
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
        if not more:
            break
        inputs += more
    with open(os.path.join(a.work, "inputs.txt"), "w") as f:
        f.write("\n".join(inputs) + "\n")
    bad = [s for s in undef if not is_upcall(s)]
    if bad:
        fail("the image reaches out of itself beyond the upcalls: " + ", ".join(bad[:8]))
    sections = tools("llvm-readobj", "--elf-output-style=GNU", "-S", raw)
    if ".tdata" in sections or ".tbss" in sections:
        fail("the image holds thread-local data")
    upcalls = [s for s in undef if is_upcall(s)]
    redef = []
    for i, u in enumerate(upcalls):
        redef += ["--redefine-sym", f"{u}=__sysimg_up_{i}"]
    obj = os.path.join(a.work, "sysimage.o")
    tools("llvm-objcopy", *redef, raw, obj)
    with open(obj, "rb") as f:
        rewritten = got_rewrite(f.read())
    with open(obj, "wb") as f:
        f.write(rewritten)
    first_args = next(iter(clients.values()))[2]
    image_base = next((int(x.split("=", 1)[1], 0) for x in first_args if x.startswith("--image-base=")), None)
    if image_base is None:
        fail("the recorded link names no --image-base")
    base = image_base + 0x20_0000 - a.window_kib * 1024
    lds = os.path.join(a.work, "layout.ld")
    with open(lds, "w") as f:
        f.write(layout(a.isa, image_base, base, upcalls))

    linked = {}
    for name, (path, rec, args) in clients.items():
        args = list(args)
        out = os.path.join(a.work, name + ".elf")
        args[args.index("-o") + 1] = out
        if "-e" in args:
            args[args.index("-e") + 1] = "__sysimg_entry"
        first = next(k for k, x in enumerate(args) if x.endswith(".o"))
        args = args[:first] + [obj] + args[first:] + ["-T", lds, "--orphan-handling=warn"]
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
        with open(out, "rb") as f:
            linked[name] = pk.Elf(f.read())
    if len(linked) < 2:
        fail("fewer than two clients linked")
    try:
        pk.compare(linked, 8 * len(upcalls))
        img, base, length = pk.sysimage_bytes(next(iter(linked.values())), a.page)
        if length > a.window_kib * 1024:
            fail(f"the image needs {length} bytes, the window holds {a.window_kib} KiB (SYSIMAGE_WINDOW_KIB)")
        dig = pk.digest(img)
        for name, elf in linked.items():
            for i, u in enumerate(upcalls):
                if u == "_start" or u.endswith("rust_begin_unwind"):
                    slot = elf.read_va(elf.section(".sysimg.data")[0] + 8 * i, 8)
                    if slot == bytes(8):
                        fail(f"{name}: its {u} upcall resolves to nothing")
            packed = pk.pack(elf, dig, base, length, a.page)
            with open(clients[name][0], "wb") as f:
                f.write(packed)
            with open(os.path.join(clients[name][1], "packed.sha256"), "w") as f:
                f.write(pk.digest(packed).hex() + "\n")
            report.append(f"{name}: client ({len(packed)} bytes)")
    except pk.PackError as e:
        fail(str(e))
    with open(a.out, "wb") as f:
        f.write(img)
    for line in report:
        print("[SYSIMG] " + line)
    print(f"[SYSIMG] {os.path.basename(a.out)}: {length} bytes at {base:#x}, {len(linked)} clients, "
          f"{len(upcalls)} upcalls, sha256 {dig.hex()[:16]}")


if __name__ == "__main__":
    main()
