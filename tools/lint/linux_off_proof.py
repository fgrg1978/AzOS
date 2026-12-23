#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""With PERSONALITY_LINUX, PERSONALITY_FOREIGN and FOREIGN_DRIVERS_LX off, no trace of Linux is left.

Per ISA it reads OFF (the native kernel), ON (the same configuration with the three on), both
.config files and OFF's volume (a FAT32 image or a directory), and fails on any of:

  sym      a defined symbol of OFF whose demangled name carries a marker: native_not_unix's SYM_DENY
           plus SYM_MARKS;
  str      a printable run in an allocated, non-executable section of OFF that carries a STR_MARKS
           marker (panic paths of the Linux modules, row names, DT strings);
  kconfig  a CONFIG_ line of the OFF .config that gives a value to a symbol of the Linux layer
           (KCONFIG_MARK): a sizing the native build still carries;
  call     a function of OFF that OFF's own roots do not reach and whose every caller in ON's call
           graph is a function OFF does not have, or another such function: code that only the
           personality reaches, found from the graphs, not from names. A function inlined into
           another is called by it (the kernels' debug info says so), so a function OFF reaches is
           native, whatever either build inlined. Callers matching TEST_CALLER do not count, so a
           ktest does not keep it alive;
  file     a file of the volume: a Linux-layer name (FILE_MARK), an ELF with an interpreter or a
           DT_NEEDED entry, or bytes (an ELF's allocated sections and symbol names, a text file
           whole: init scripts, CONFIG.INI, rows) that carry a STR_MARKS marker. A licence text
           is none: LICENSES/<id>.txt with the bytes of this tree's file is the wording the
           licence's author fixed, whatever systems it names, and says nothing about the image;
  control  ON must show the markers OFF may not (native_not_unix's control, a string, the Kconfig
           line PERSONALITY_LINUX=y) and a call graph with personality-only functions in it, and
           both kernels must record their inlining and most of OFF's functions be reached from its
           roots, so a clean OFF is the code's absence and not a pattern that matches nothing.

A missing ELF, .config or volume is red, never a skip. There is no baseline: an exception is a row
of tools/lint/linux_off_proof.tsv, `kind<TAB>isa|*<TAB>regex<TAB>owner<TAB>reason`; a row without an
owner or a reason, or one that matches nothing on the ISAs of the run, is red.

Usage: linux_off_proof.py ISA=OFF_ELF,ON_ELF,OFF_CONFIG,ON_CONFIG,VOLUME ... | --self-test
Environment: LLVM_BIN (directory of llvm-nm and llvm-objdump), as native_not_unix.py."""
import bisect
import os
import re
import struct
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "."))
import native_not_unix as nnu  # noqa: E402

EXCEPTIONS = os.path.join(nnu.ROOT, "tools/lint/linux_off_proof.tsv")
ISAS = ("riscv64", "aarch64", "x86_64")
KINDS = ("sym", "str", "kconfig", "call", "file")

SYM_MARKS = dict(nnu.SYM_DENY)
SYM_MARKS.update({
    "linux": r"(?i)linux",
    "lx": r"\bazos_lx|\blx_sys\b|\blxrt\b|::lx::|azos_drv_lx|\blx_server\b",
    "foreign_abi": r"foreign_entry|foreign_resume|foreign_fork|::foreign::",
})
SYM_RE = {k: re.compile(v) for k, v in SYM_MARKS.items()}
# Rust packs string literals end to end: an image name can follow a word character.
STR_MARKS = re.compile(rb"(?i)linux|/proc/self|LX[A-Z0-9_]*\.ELF|BUSYBOX\.ELF|\bGLIBC_|\bmusl\b")
KCONFIG_MARK = re.compile(r"^CONFIG_((?:\w+_)?(?:LINUX|LX[A-Z]*)(?:_\w+)?|PERSONALITY_FOREIGN|BUSYBOX\w*)=(.*)$")
FILE_MARK = re.compile(r"(?i)(?:^|/)(?:LX[A-Z0-9_]*\.ELF|BUSYBOX\.(?:ELF|TXT|CFG)|LD-LINUX[^/]*|[^/]*\.SO(?:\.\d+)*)$")
TEST_CALLER = re.compile(r"::ktest::|\bktest_|::selftest::")
CODE_TYPES = set("tTwW")
MIN_PERSONALITY_ONLY = 20
MIN_NATIVE_LIVE = 0.5

SHF_ALLOC, SHF_EXECINSTR, SHT_NOBITS, SHT_SYMTAB = 2, 4, 8, 2
PT_DYNAMIC, PT_INTERP, PT_LOAD, DT_NEEDED, DT_STRTAB = 2, 3, 1, 1, 5


def elf_sections(d):
    """-> [(name, type, flags, offset, size, link)] of an ELF64 little-endian image."""
    if d[:4] != b"\x7fELF" or d[4] != 2 or d[5] != 1:
        raise ValueError("not an ELF64 little-endian file")
    shoff, = struct.unpack_from("<Q", d, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", d, 0x3a)
    raw = [struct.unpack_from("<IIQQQQII", d, shoff + i * shentsize) for i in range(shnum)]
    if not raw:
        return []
    stro = raw[shstrndx][4]
    out = []
    for nm, typ, flags, _addr, off, size, link, _info in raw:
        end = d.find(b"\0", stro + nm)
        out.append((d[stro + nm:end].decode("latin1"), typ, flags, off, size, link))
    return out


def elf_strings(d, sections=None):
    """Printable runs of 5+ bytes in the allocated, non-executable sections that hold bytes."""
    out = []
    for _n, typ, flags, off, size, _l in sections if sections is not None else elf_sections(d):
        if flags & SHF_ALLOC and not flags & SHF_EXECINSTR and typ != SHT_NOBITS:
            out += [m.group() for m in re.finditer(rb"[\x20-\x7e]{5,}", d[off:off + size])]
    return out


def elf_symbol_names(d, sections):
    """The bytes of the string tables the symbol tables use (mangled names, searched as text)."""
    out = []
    for _n, typ, _f, _o, _s, link in sections:
        if typ == SHT_SYMTAB and link < len(sections):
            s = sections[link]
            out.append(d[s[3]:s[3] + s[4]])
    return out


def elf_loader_needs(d):
    """-> (interpreter or None, [DT_NEEDED names]) from the program headers."""
    phoff, = struct.unpack_from("<Q", d, 0x20)
    phentsize, phnum = struct.unpack_from("<HH", d, 0x36)
    ph = [struct.unpack_from("<IIQQQQQQ", d, phoff + i * phentsize) for i in range(phnum)]
    interp, needed, loads, dyn = None, [], [], None
    for typ, _fl, off, vaddr, _pa, filesz, _ms, _al in ph:
        if typ == PT_INTERP:
            interp = d[off:off + filesz].rstrip(b"\0").decode("latin1")
        elif typ == PT_LOAD:
            loads.append((vaddr, off, filesz))
        elif typ == PT_DYNAMIC:
            dyn = (off, filesz)
    if dyn:
        ents = [struct.unpack_from("<qQ", d, dyn[0] + i) for i in range(0, dyn[1] - 15, 16)]
        strtab = next((v for t, v in ents if t == DT_STRTAB), None)
        base = next((o + strtab - va for va, o, sz in loads if strtab is not None and va <= strtab < va + sz), None)
        for t, v in ents:
            if t == DT_NEEDED:
                if base is None:
                    needed.append(f"<needed at {v:#x}, no string table>")
                else:
                    needed.append(d[base + v:d.find(b"\0", base + v)].decode("latin1"))
    return interp, needed


def fat32_files(img):
    """-> {path: bytes} of every file of a FAT32 volume (no partition table, as mkfs.fat makes it)."""
    bps, spc = struct.unpack_from("<HB", img, 11)
    reserved, nfats = struct.unpack_from("<HB", img, 14)
    fatsz, = struct.unpack_from("<I", img, 36)
    root, = struct.unpack_from("<I", img, 44)
    if bps not in (512, 1024, 2048, 4096) or not spc or img[82:90] != b"FAT32   ":
        raise ValueError("not a FAT32 volume")
    fat = reserved * bps
    data = (reserved + nfats * fatsz) * bps
    csize = bps * spc

    def chain(c):
        seen = []
        while 2 <= c < 0x0FFFFFF8 and c not in seen:
            seen.append(c)
            c = struct.unpack_from("<I", img, fat + 4 * c)[0] & 0x0FFFFFFF
        return b"".join(img[data + (x - 2) * csize:data + (x - 1) * csize] for x in seen)

    out, todo = {}, [("", root)]
    while todo:
        prefix, clus = todo.pop()
        raw, lfn = chain(clus), {}
        for i in range(0, len(raw), 32):
            e = raw[i:i + 32]
            if e[0] == 0:
                break
            if e[0] == 0xE5:
                lfn = {}
                continue
            if e[11] == 0x0F:
                lfn[e[0] & 0x1F] = (e[1:11] + e[14:26] + e[28:32]).decode("utf-16-le", "replace")
                continue
            if e[11] & 0x08:
                lfn = {}
                continue
            short = e[0:8].decode("latin1").rstrip() + ("." + e[8:11].decode("latin1").rstrip()
                                                        if e[8:11].strip() else "")
            name = "".join(lfn[k] for k in sorted(lfn)).split("\0")[0] if lfn else short
            lfn = {}
            if name in (".", ".."):
                continue
            first = struct.unpack_from("<H", e, 20)[0] << 16 | struct.unpack_from("<H", e, 26)[0]
            if e[11] & 0x10:
                todo.append((prefix + name + "/", first))
            else:
                out[prefix + name] = chain(first)[:struct.unpack_from("<I", e, 28)[0]]
    return out


def volume_files(path):
    if os.path.isdir(path):
        out = {}
        for d, _, fs in os.walk(path):
            for f in sorted(fs):
                p = os.path.join(d, f)
                with open(p, "rb") as fh:
                    out[os.path.relpath(p, path)] = fh.read()
        return out
    with open(path, "rb") as fh:
        return fat32_files(fh.read())


def norm(name):
    name = re.sub(r"\[[0-9a-f]+\]", "", name)
    name = re.sub(r"::h[0-9a-f]{16}$", "", name)
    name = re.sub(r"\.llvm\.\d+$", "", name)
    return re.sub(r"(?:\.(?:cold|\d+))+$", "", name)


def nm_functions(nm_text):
    """-> {normalised name: (address, size)} of the code symbols of `llvm-nm -C -S --defined-only` text."""
    out = {}
    for line in nm_text.splitlines():
        f = nnu.nm_fields(line)
        if f and f[1] in CODE_TYPES and not f[2].startswith(".L"):
            try:
                out.setdefault(norm(f[2]), (int(line.split(None, 1)[0], 16), f[0]))
            except ValueError:
                pass
    return out


HDR = re.compile(r"^([0-9a-f]+) <(.+)>:\s*$")
INS = re.compile(r"^\s*([0-9a-f]+):\s+(\S.*)$")
AUIPC = re.compile(r"^auipc\s+(\w+),\s*(-?(?:0x)?[0-9a-f]+)\s*$")
IMM = r"-?(?:0x[0-9a-f]+|\d+)"
LO12 = re.compile(rf"^(?:jalr|jr|addi)\s+(?:\w+,\s*)?(?:(\w+),\s*({IMM})|({IMM})\((\w+)\))\s*(?:<.*)?$")


ADRP = re.compile(r"^adrp\s+(x\d+),\s*0x([0-9a-f]+)")
A64LO = re.compile(rf"^(?:add\s+(x\d+),\s*(x\d+),\s*#({IMM})|ldr\w*\s+([xw]\d+),\s*\[(x\d+)(?:,\s*#({IMM}))?\])")
A64DEST = re.compile(r"^[a-z][\w.]*\s+([xw]\d+)\b")
INLINED = re.compile(r"^; .*?:\d+:\d+: (?!end of )(.+) inlined into ")
EXPLICIT = re.compile(r"(?:^|[\s,#])0x([0-9a-f]+)\s*<[^>]*>\s*$")


def function_at(funcs):
    addrs = sorted((a, s, n) for n, (a, s) in funcs.items())
    keys = [a for a, _, _ in addrs]

    def at(addr):
        i = bisect.bisect_right(keys, addr) - 1
        return addrs[i][2] if i >= 0 and addr < addrs[i][0] + max(addrs[i][1], 1) else None
    return at


def references(objdump_text, funcs):
    """-> ({callee: {callers}}, {address: {functions}}) from `objdump` text. An edge is a function
    inlined into the one the line stands in, or an address an instruction gives (calls, tail jumps, address loads: the printed target, x86's
    `# 0x...` operand, riscv64's auipc paired with the jalr, jr or addi that uses its register,
    aarch64's adrp paired with the add or ldr that uses it) when it falls inside a function of
    `funcs`, or else the `<symbol>` the line names; every such address that falls in no function
    is kept in the second map, the data a function addresses. adrp's own `<symbol>` is a page, not
    a target."""
    at = function_at(funcs)
    callers, addr_refs, cur, hi = {}, {}, None, {}
    for line in objdump_text.splitlines():
        m = HDR.match(line)
        if m:
            # A compiler's local label (riscv64 keeps `.Lpcrel_hi*`) stands inside a function and starts none.
            if not m.group(2).startswith(".L"):
                cur, hi = norm(m.group(2)), {}
            continue
        if cur is None:
            continue
        m = INLINED.match(line)
        if m:
            if norm(m.group(1)) in funcs:
                callers.setdefault(norm(m.group(1)), set()).add(cur)
            continue
        m = INS.match(line)
        if not m:
            continue
        pc, text = int(m.group(1), 16), m.group(2).strip()
        targets, addrs = [], []
        a = ADRP.match(text)
        if a:
            hi[a.group(1)] = int(a.group(2), 16)
            continue
        e = EXPLICIT.search(text)
        if e:
            addrs.append(int(e.group(1), 16))
        elif text.endswith(">") and " <" in text:
            targets.append(norm(re.sub(r"\+0x[0-9a-f]+$", "", text[text.find(" <") + 2:text.rindex(">")])))
        a = AUIPC.match(text)
        if a:
            hi[a.group(1)] = pc + (int(a.group(2), 0) << 12)
        else:
            r = LO12.match(text)
            if r:
                reg, off = (r.group(1), r.group(2)) if r.group(1) else (r.group(4), r.group(3))
                if reg in hi:
                    addrs.append(hi.pop(reg) + int(off, 0))
            r = A64LO.match(text)
            dest = A64DEST.match(text)
            dest = dest and "x" + dest.group(1)[1:]
            if r:
                src, off = (r.group(2), r.group(3)) if r.group(2) else (r.group(5), r.group(6) or "0")
                if src in hi:
                    addrs.append(hi[src] + int(off, 0))
            if dest in hi:
                hi.pop(dest)
        for x in addrs:
            t = at(x)
            if t:
                targets.append(t)
            else:
                addr_refs.setdefault(x, set()).add(cur)
        for t in targets:
            if t != cur:
                callers.setdefault(t, set()).add(cur)
    return callers, addr_refs


def call_graph(objdump_text, funcs):
    return references(objdump_text, funcs)[0]


SHT_RELA = 4
DATA_WINDOW = 4096


def elf_layout(d):
    """-> (entry, [(name, start, end, flags)] of the allocated sections, [(where, value)]): every
    8-byte word of an allocated, non-executable section, and every relocation's (offset, addend),
    so a pointer a position-independent image stores as a RELATIVE relocation is read too."""
    entry, = struct.unpack_from("<Q", d, 0x18)
    shoff, = struct.unpack_from("<Q", d, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", d, 0x3a)
    raw = [struct.unpack_from("<IIQQQQII", d, shoff + i * shentsize) for i in range(shnum)]
    stro = raw[shstrndx][4] if raw else 0
    secs, words = [], []
    for nm, typ, flags, addr, off, size, _link, _info in raw:
        name = d[stro + nm:d.find(b"\0", stro + nm)].decode("latin1")
        if typ == SHT_RELA:
            words += [(o, v & (2 ** 64 - 1)) for o, _i, v in
                      (struct.unpack_from("<QQq", d, off + i) for i in range(0, size - 23, 24))]
        if not flags & SHF_ALLOC:
            continue
        secs.append((name, addr, addr + size, flags))
        if typ != SHT_NOBITS and not flags & SHF_EXECINSTR:
            words += [(addr + 8 * i, v) for i, (v,) in
                      enumerate(struct.iter_unpack("<Q", d[off:off + size - size % 8]))]
    return entry, secs, words


def native_live(funcs, callers, addr_refs, layout):
    """-> the functions of a kernel reachable from its roots (the entry and the code of every
    executable section but .text, which the linker keeps whole) over code edges and data edges.
    A data edge: a word that holds a function's address belongs to the nearest address at or below
    it, in the same section and within DATA_WINDOW, that code addresses (a vtable, a table, a
    static), and the functions that address it reach the function. A word no code addresses
    reaches nothing, so an unread path leaves a function dead (red), never alive. Tests
    (TEST_CALLER) are no roots and reach nothing."""
    entry, secs, words = layout
    at = function_at(funcs)
    starts = {a: n for n, (a, _s) in funcs.items()}
    edges = {}
    for callee, cs in callers.items():
        for c in cs:
            edges.setdefault(c, set()).add(callee)
    refs = sorted(addr_refs)
    sec_of = function_at({n: (s, e - s) for n, s, e, _f in secs})
    for where, value in words:
        f = starts.get(value)
        if f is None:
            continue
        i = bisect.bisect_right(refs, where) - 1
        if i < 0 or where - refs[i] >= DATA_WINDOW or sec_of(refs[i]) != sec_of(where):
            continue
        for c in addr_refs[refs[i]]:
            edges.setdefault(c, set()).add(f)
    aliases = {}
    for n, (a, _s) in funcs.items():
        aliases.setdefault(a, []).append(n)
    roots = {at(entry)} if at(entry) else set()
    for name, s, e, flags in secs:
        if flags & SHF_EXECINSTR and name != ".text":
            roots |= {n for n, (a, _z) in funcs.items() if s <= a < e}
    live, todo = set(), [r for r in roots if not TEST_CALLER.search(r)]
    while todo:
        f = todo.pop()
        if f in live:
            continue
        live.add(f)
        todo += [g for g in edges.get(f, ()) if g not in live and not TEST_CALLER.search(g)]
        # x86_64 keeps constants in .text: the disassembly labels them, `nm` does not list them as functions.
        if f in funcs:
            todo += [g for g in aliases.get(funcs[f][0], ()) if g not in live]
    return live


def personality_only_reach(on_funcs, off_funcs, callers, off_live):
    """-> ({f of OFF: one of its callers in ON}, functions OFF lacks): f is not in `off_live` and is
    called in ON only from functions OFF lacks or from other such f, tests not counted."""
    only = set(on_funcs) - set(off_funcs)
    left = {f: cs for f in set(off_funcs) & set(on_funcs) - set(off_live)
            if (cs := {c for c in callers.get(f, ()) if not TEST_CALLER.search(c)})}
    out = {}
    while new := {f: min(cs) for f, cs in left.items() if f not in out and cs <= only | out.keys()}:
        out.update(new)
    return dict(sorted(out.items())), only


def sym_hits(nm_text):
    out = []
    for line in nm_text.splitlines():
        f = nnu.nm_fields(line)
        if f:
            out += [(k, f[2]) for k, rx in SYM_RE.items() if rx.search(f[2])]
    return out


def str_hits(strings):
    return sorted({s.decode("latin1") for s in strings if STR_MARKS.search(s)})


def kconfig_hits(text):
    return [m.group(1) for m in (KCONFIG_MARK.match(l.strip()) for l in text.splitlines()) if m and m.group(2) != "n"]


def licence_text(path, data):
    """Is this file, byte for byte, the licence text the tree holds under the same name?"""
    own = os.path.join(nnu.ROOT, path)
    return bool(re.fullmatch(r"LICENSES/[\w.-]+\.txt", path)) and os.path.isfile(own) and read(own, "rb") == data


def file_hits(files):
    """-> [(path, why)] of the volume's files that carry a trace."""
    out = []
    for path, b in sorted(files.items()):
        if FILE_MARK.search(path):
            out.append((path, "a Linux-layer file name"))
        if b[:4] == b"\x7fELF":
            try:
                secs = elf_sections(b)
                interp, needed = elf_loader_needs(b)
            except (ValueError, struct.error) as e:
                out.append((path, f"an ELF that does not parse: {e}"))
                continue
            if interp:
                out.append((path, f"interpreter {interp}"))
            out += [(path, f"needs {n}") for n in needed]
            hits = str_hits(elf_strings(b, secs))
            for blob in elf_symbol_names(b, secs):
                hits += [n.decode("latin1") for n in blob.split(b"\0") if STR_MARKS.search(n)]
        else:
            hits = [] if licence_text(path, b) else str_hits(re.findall(rb"[\x20-\x7e]{5,}", b))
        out += [(path, f"carries {h[:100]!r}") for h in hits]
    return out


def read_exceptions(path=EXCEPTIONS):
    """-> ([(kind, isa, regex, owner, reason)], [errors])."""
    rows, bad = [], []
    if not os.path.exists(path):
        return rows, bad
    for n, line in enumerate(open(path, encoding="utf-8"), 1):
        if line.startswith("#") or not line.strip():
            continue
        f = line.rstrip("\n").split("\t")
        if len(f) != 5 or f[0] not in KINDS or not f[3].strip() or not f[4].strip() \
                or (f[1] != "*" and f[1] not in ISAS):
            bad.append(f"{os.path.relpath(path, nnu.ROOT)}:{n}: not kind, isa, regex, owner, reason: {line.strip()!r}")
            continue
        try:
            rows.append((f[0], f[1], re.compile(f[2]), f[3], f[4]))
        except re.error as e:
            bad.append(f"{os.path.relpath(path, nnu.ROOT)}:{n}: {e}")
    return rows, bad


class Run:
    def __init__(self, exceptions):
        self.exc, self.used, self.red = exceptions, set(), []

    def report(self, isa, kind, subject, why):
        for i, (k, ei, rx, _o, _r) in enumerate(self.exc):
            if k == kind and ei in ("*", isa) and rx.search(subject):
                self.used.add(i)
                return
        self.red.append(f"{isa}: {kind}: {why}")

    def unused(self, isas):
        return [f"exception {k} {ei} {rx.pattern!r} ({o}) matches nothing"
                for i, (k, ei, rx, o, _r) in enumerate(self.exc)
                if i not in self.used and (ei == "*" and set(ISAS) <= set(isas) or ei in isas)]


def check_isa(run, isa, off_nm, on_nm, off_strings, on_strings, off_cfg, on_cfg, files, on_dis, off_dis, off_layout):
    """Every check of one ISA from already read texts; findings go to `run`."""
    for k, name in sym_hits(off_nm):
        run.report(isa, "sym", name, f"{name} (marker {k})")
    for s in str_hits(off_strings):
        run.report(isa, "str", s, f"string {s[:120]!r}")
    for name in kconfig_hits(off_cfg):
        run.report(isa, "kconfig", name, f"CONFIG_{name} is set with the personality off")
    for path, why in file_hits(files):
        run.report(isa, "file", f"{path}: {why}", f"{path}: {why}")
    if not any(b[:4] == b"\x7fELF" for b in files.values()):
        run.red.append(f"{isa}: volume: no program on it (wrong volume?)")
    off_f, on_f = nm_functions(off_nm), nm_functions(on_nm)
    callers = call_graph(on_dis, on_f)
    edges = sum(len(v) for v in callers.values())
    if len(on_f) < 100 or edges < max(100, len(on_f) // 8):
        run.red.append(f"{isa}: control: ON's call graph is unreadable ({len(on_f)} functions, {edges} edges)")
    for side, dis in (("ON", on_dis), ("OFF", off_dis)):
        if " inlined into " not in dis:
            run.red.append(f"{isa}: control: {side} records no inlining (no debug info?)")
    live = native_live(off_f, *references(off_dis, off_f), off_layout)
    if len(live) < len(off_f) * MIN_NATIVE_LIVE:
        run.red.append(f"{isa}: control: OFF's roots reach {len(live)} of its {len(off_f)} functions: its graph is unreadable")
    reach, only = personality_only_reach(on_f, off_f, callers, live)
    if len(only) < MIN_PERSONALITY_ONLY:
        run.red.append(f"{isa}: control: ON has {len(only)} functions OFF lacks: the personality is not on in ON")
    for f, via in reach.items():
        run.report(isa, "call", f, f"{f}: nothing native reaches it; in ON {via} calls it")
    run.red += [f"{isa}: control: ON {m}" for m in nnu.control_misses(on_nm)]
    if not str_hits(on_strings):
        run.red.append(f"{isa}: control: ON carries no marked string")
    if "PERSONALITY_LINUX" not in kconfig_hits(on_cfg):
        run.red.append(f"{isa}: control: ON's .config does not set PERSONALITY_LINUX")


def llvm_tool(name):
    tool = os.path.join(os.path.dirname(nnu.llvm_nm()), name)
    if not os.access(tool, os.X_OK):
        raise SystemExit(f"linux_off_proof: no {name} next to llvm-nm")
    return tool


def objdump(elf):
    r = subprocess.run([llvm_tool("llvm-objdump"), "-d", "-C", "--no-show-raw-insn", "--debug-inlined-funcs=limits-only", elf],
                       capture_output=True, text=True)
    if r.returncode:
        raise SystemExit(f"linux_off_proof: llvm-objdump {elf} failed: {r.stderr.strip()[:300]}")
    return r.stdout


def read(path, mode="r"):
    with open(path, mode) as fh:
        return fh.read()


def main(argv):
    if "--self-test" in argv:
        return self_test()
    cells = {}
    for a in argv:
        isa, _, rest = a.partition("=")
        parts = rest.split(",")
        if isa not in ISAS or len(parts) != 5:
            print(f"linux_off_proof: {a!r} is not ISA=OFF_ELF,ON_ELF,OFF_CONFIG,ON_CONFIG,VOLUME")
            return 2
        cells[isa] = parts
    if not cells:
        print("linux_off_proof: no ISA given")
        return 2
    exc, bad = read_exceptions()
    run = Run(exc)
    run.red += bad
    for isa, (off, on, off_cfg, on_cfg, vol) in sorted(cells.items()):
        missing = [p for p in (off, on, off_cfg, on_cfg, vol) if not os.path.exists(p)]
        if missing:
            run.red.append(f"{isa}: missing {', '.join(missing)} (make linux-off-proof builds them)")
            continue
        off_b, on_b = read(off, "rb"), read(on, "rb")
        check_isa(run, isa, nnu.elf_nm(off), nnu.elf_nm(on), elf_strings(off_b), elf_strings(on_b),
                  read(off_cfg), read(on_cfg), volume_files(vol), objdump(on), objdump(off), elf_layout(off_b))
    run.red += run.unused(list(cells))
    if run.red:
        print(f"linux_off_proof: {len(run.red)} trace(s) of Linux with the personality off:")
        for m in run.red:
            print("  " + m)
        return 1
    print(f"linux_off_proof: ok ({', '.join(sorted(cells))}; {len(run.used)} exception row(s) used)")
    return 0


def fat32_image(entries):
    """A FAT32 volume for the self-test: `entries` is {path: bytes}, one directory level at most."""
    bps, reserved, fatsz = 512, 32, 1
    clusters, fat, nxt = {}, [0x0FFFFFF8, 0x0FFFFFFF], [3]

    def alloc(blob):
        n = max(1, -(-len(blob) // bps))
        first = nxt[0]
        for k in range(n):
            fat.append(first + k + 1 if k < n - 1 else 0x0FFFFFFF)
            clusters[first + k] = blob[k * bps:(k + 1) * bps]
        nxt[0] += n
        return first

    def entry(name, attr, first, size):
        base, _, ext = name.upper().partition(".")
        return (base.ljust(8)[:8] + ext.ljust(3)[:3]).encode() + bytes([attr]) + bytes(8) + \
            struct.pack("<H", first >> 16) + bytes(4) + struct.pack("<HI", first & 0xFFFF, size)

    fat.append(0x0FFFFFFF)
    dirs = {}
    for path, blob in entries.items():
        d, _, f = path.rpartition("/")
        dirs.setdefault(d, []).append((f, blob))
    root = b""
    for d, items in sorted(dirs.items(), key=lambda x: x[0] != ""):
        body = b"".join(entry(f, 0x20, alloc(b), len(b)) for f, b in items)
        if d:
            root += entry(d, 0x10, alloc(body), 0)
        else:
            root += body
    clusters[2] = root
    img = bytearray((reserved + fatsz) * bps + (nxt[0] - 2) * bps)
    struct.pack_into("<HBHB", img, 11, bps, 1, reserved, 1)
    struct.pack_into("<I", img, 36, fatsz)
    struct.pack_into("<I", img, 44, 2)
    img[82:90] = b"FAT32   "
    for i, v in enumerate(fat):
        struct.pack_into("<I", img, reserved * bps + 4 * i, v)
    for c, blob in clusters.items():
        o = (reserved + fatsz) * bps + (c - 2) * bps
        img[o:o + len(blob)] = blob
    return bytes(img)


def tiny_elf(rodata=b"", interp=None, needed=(), symnames=b"", rela=b""):
    """An ELF64 for the self-test: .rodata, a symbol string table, optional PT_INTERP, DT_NEEDED and
    relocations."""
    dynstr = b"\0" + b"\0".join(needed) + b"\0" if needed else b""
    body = bytearray(64)
    phs, secs = [], [(0, 0, 0, 0, 0, 0)]
    shstr = b"\0.rodata\0.strtab\0.symtab\0.dynamic\0"

    def put(blob):
        o = len(body)
        body.extend(blob)
        return o

    ro = put(rodata)
    secs.append((1, 1, SHF_ALLOC, ro, len(rodata), 0))
    st = put(symnames or b"\0")
    secs.append((9, 3, 0, st, len(symnames or b"\0"), 0))
    sy = put(bytes(24))
    secs.append((17, SHT_SYMTAB, 0, sy, 24, 2))
    if interp:
        o = put(interp + b"\0")
        phs.append((PT_INTERP, o, o, len(interp) + 1))
    if needed:
        ds = put(dynstr)
        phs.append((PT_LOAD, ds, ds, len(dynstr)))
        offs, k = [], 1
        for n in needed:
            offs.append(k)
            k += len(n) + 1
        dyn = b"".join(struct.pack("<qQ", DT_NEEDED, o) for o in offs) + struct.pack("<qQ", DT_STRTAB, ds) + bytes(16)
        do = put(dyn)
        phs.append((PT_DYNAMIC, do, do, len(dyn)))
        secs.append((25, 6, SHF_ALLOC, do, len(dyn), 0))
    if rela:
        secs.append((0, SHT_RELA, 0, put(rela), len(rela), 0))
    so = put(shstr)
    secs.append((0, 3, 0, so, len(shstr), 0))
    secs[0] = (0, 0, 0, 0, 0, 0)
    shnames = [0, 1, 9, 17] + ([25] if needed else []) + ([0] if rela else []) + [0]
    phoff = put(b"".join(struct.pack("<IIQQQQQQ", t, 4, o, va, va, sz, sz, 8) for t, o, va, sz in phs))
    shoff = put(b"".join(struct.pack("<IIQQQQIIQQ", shnames[i], s[1], s[2], 0, s[3], s[4], s[5], 0, 1, 0)
                         for i, s in enumerate(secs)))
    body[0:16] = b"\x7fELF\x02\x01\x01" + bytes(9)
    struct.pack_into("<HHIQQQIHHHHHH", body, 16, 2, 0xF3, 1, 0, phoff, shoff, 0, 64, 56, len(phs), 64,
                     len(secs), len(secs) - 1)
    return bytes(body)


def self_test():
    bad = []
    on_nm = "\n".join([
        "0000000080001000 0000000000000040 T azos_syscall::linux::dispatch",
        "0000000080001100 0000000000000040 T azos_syscall::linux::sys_fork",
        "0000000080001200 0000000000000040 T azos_syscall::natfork::fork_task",
        "0000000080001300 0000000000000040 T azos_sched::foreign::step",
        "0000000080001400 0000000000000a00 B azos_sched::signal_state::TABLE",
        "0000000080002000 0000000000000040 T azos_caps::cap_store::fork_source",
        "0000000080002100 0000000000000040 T azos_sched::scheduler::schedule",
        "0000000080002200 0000000000000040 T kernel::ktest::caps::fork_source_case",
        "0000000080002300 0000000000000040 T azos_mm::vmm::map",
        "0000000080002400 0000000000000040 T azos_syscall::dispatch",
    ] + [f"00000000{0x80030000 + 0x40 * i:08x} 0000000000000040 T azos_syscall::linux::op{i}" for i in range(120)])
    off_nm = "\n".join([
        "0000000080002000 0000000000000040 T azos_caps::cap_store::fork_source",
        "0000000080002100 0000000000000040 T azos_sched::scheduler::schedule",
        "0000000080002200 0000000000000040 T kernel::ktest::caps::fork_source_case",
        "0000000080002300 0000000000000040 T azos_mm::vmm::map",
        "0000000080002400 0000000000000040 T azos_syscall::dispatch",
    ])
    on_dis = "\n".join([
        "; crates/x.rs:1:2: core::nothing inlined into azos_mm::nowhere",
        "0000000080001000 <azos_syscall::linux::dispatch>:",
        "80001000:      bl 0x80002000 <azos_caps::cap_store::fork_source>",
        "80001004:      bl 0x80002300 <azos_mm::vmm::map+0x8>",
        "; crates/core/syscall/src/linux.rs:9:5: azos_syscall::linux::op1 inlined into azos_syscall::linux::dispatch",
        "0000000080002200 <kernel::ktest::caps::fork_source_case>:",
        "80002200:      bl 0x80002000 <azos_caps::cap_store::fork_source>",
        "0000000080002400 <azos_syscall::dispatch>:",
        "80002400:      bl 0x80002300 <azos_mm::vmm::map>",
        "80002404:      b 0x80001000 <azos_syscall::linux::dispatch>",
        "80002408:      bl 0x80002100 <azos_sched::scheduler::schedule>",
        "0000000080002100 <azos_sched::scheduler::schedule>:",
        "80002100:      auipc ra, 0x0",
        "80002104:      jalr 512(ra)",
        "80002108:      auipc a0, 0x1",
        "8000210c:      addi a0, a0, 16",
    ] + [f"{0x80030000 + 0x40 * i:016x} <azos_syscall::linux::op{i}>:\n"
         f"{0x80030000 + 0x40 * i:x}:      bl 0x80002100 <azos_sched::scheduler::schedule>" for i in range(120)])
    callers = call_graph(on_dis, nm_functions(on_nm))
    if callers.get("azos_mm::vmm::map") != {"azos_syscall::linux::dispatch", "azos_syscall::dispatch", "azos_sched::scheduler::schedule"}:
        bad.append(f"call graph: callers of map {callers.get('azos_mm::vmm::map')} (bl, +offset, auipc+jalr)")
    reach, only = personality_only_reach(nm_functions(on_nm), nm_functions(off_nm), callers, set())
    if set(reach) != {"azos_caps::cap_store::fork_source"}:
        bad.append(f"differential: {sorted(reach)} != fork_source (a ktest caller does not keep it; map has a native caller)")
    if personality_only_reach(nm_functions(on_nm), nm_functions(off_nm), callers, set(reach))[0]:
        bad.append("differential: a function OFF's roots reach is a trace")
    chain, _ = personality_only_reach({"p", "a", "b", "c", "n"}, {"a", "b", "c", "n"},
                                      {"a": {"p"}, "b": {"a"}, "c": {"b", "n"}}, {"n"})
    if set(chain) != {"a", "b"}:
        bad.append(f"differential: {sorted(chain)}: a leftover's own callee is one, a native function's is not")
    if "azos_syscall::linux::dispatch" not in only:
        bad.append("differential: the personality-only set misses linux::dispatch")
    native = {n: (0x1000 + 0x100 * i, 0x100) for i, n in enumerate(
        ("entry", "near", "far", "loaded", "vector", "case::ktest::x", "tested", "orphan"))}
    native["alias"] = native["near"]
    code = """0000000000001000 <entry>:
    1000:      bl 0x1100 <near>
    1004:      adrp x8, 0x9000 <near+0x7f00>
    1008:      add x8, x8, #0x10
000000000000100c <.Lpcrel_hi1>:
    100c:      adrp x9, 0xa000 <orphan>
    1010:      ldr x10, [x9, #0x20]
0000000000001400 <vector>:
    1400:      leaq 0x7c00(%rip), %rax  # 0x9800 <orphan+0x8000>
0000000000001500 <case::ktest::x>:
    1500:      bl 0x1600 <tested>
"""
    calls, refs = references(code, native)
    if calls != {"near": {"entry"}, "tested": {"case::ktest::x"}} or \
            refs != {0x9010: {"entry"}, 0xa020: {"entry"}, 0x9800: {"vector"}}:
        bad.append(f"references: {calls} {refs} (adrp's own symbol is a page; its add, its ldr, x86's comment)")
    secs = [(".text", 0x1000, 0x1400, 6), (".text.vectors", 0x1400, 0x1500, 6), (".text.cold", 0x1500, 0x1500, 6),
            (".rodata", 0x9000, 0x9f00, 2), (".data", 0xa000, 0xc000, 3)]
    calls["a constant in .text"] = {"entry"}
    words = [(0x9020, 0x1200), (0xa020, 0x1300), (0x9008, 0x1700), (0xa010, 0x1700), (0xb020, 0x1700)]
    live = native_live(native, calls, refs, (0x1000, secs, words))
    if live != {"entry", "near", "alias", "far", "loaded", "vector", "a constant in .text"}:
        bad.append(f"native_live: {sorted(live)} (a table's word, a loaded pointer, a kept section; not what a test calls, "
                   "nor what only a word nobody addresses holds)")
    elf = tiny_elf(struct.pack("<Q", 0x1234), rela=struct.pack("<QQq", 0x50, 0x403, 0x1200))
    entry, secs, words = elf_layout(elf)
    if (".rodata", 0, 8, SHF_ALLOC) not in secs or not {(0, 0x1234), (0x50, 0x1200)} <= set(words):
        bad.append(f"elf_layout: {secs} {words} (a data word and a relocation's addend)")

    if norm("azos_sched::foo::h0123456789abcdef") != "azos_sched::foo" or norm("x.llvm.123") != "x" or norm("y.cold.1") != "y":
        bad.append("norm: hash, .llvm and .cold suffixes not dropped")

    vol_clean = {"SH.ELF": tiny_elf(b"native shell\0prompt> "), "CONFIG.INI": b"autorun=SH.ELF\n",
                 "ETC/INIT.RC": b"start SH.ELF\n"}
    vol = dict(vol_clean)
    vol.update({"LXHELLO.ELF": tiny_elf(b"hello"), "DYN.ELF": tiny_elf(b"x", interp=b"/lib/ld-musl.so.1", needed=[b"libc.so"]),
                "TOOL.ELF": tiny_elf(b"opening /proc/self/maps "), "SYM.ELF": tiny_elf(b"plain", symnames=b"\0_RNv8linux_rt4open\0"),
                "ETC/ROWS.TXT": b'[task.x]\nabi = "linux"\n'})
    try:
        got = fat32_files(fat32_image(vol))
    except (ValueError, struct.error) as e:
        got = {}
        bad.append(f"fat32: {e}")
    if set(got) != set(vol) or got.get("ETC/INIT.RC") != b"start SH.ELF\n":
        bad.append(f"fat32: read {sorted(got)} != {sorted(vol)}")
    hits = file_hits(got)
    for path, want in [("LXHELLO.ELF", "file name"), ("DYN.ELF", "interpreter"), ("DYN.ELF", "needs libc.so"),
                       ("TOOL.ELF", "/proc/self"), ("SYM.ELF", "linux_rt"), ("ETC/ROWS.TXT", "linux")]:
        if not any(p == path and want in w for p, w in hits):
            bad.append(f"file canary: {path} ({want}) not found in {hits}")
    if file_hits(vol_clean):
        bad.append(f"file: a clean volume has traces {file_hits(vol_clean)}")

    lgpl = read(os.path.join(nnu.ROOT, "LICENSES/LGPL-2.1-or-later.txt"), "rb")
    if file_hits({"LICENSES/LGPL-2.1-or-later.txt": lgpl}):
        bad.append("file: a licence text of the tree is a trace")
    if not file_hits({"LICENSES/LGPL-2.1-or-later.txt": lgpl + b"linux_rt\n"}) or not file_hits({"NOTES.TXT": lgpl}) \
            or not file_hits({"LICENSES/OTHER.txt": lgpl}) or not file_hits({"NOTICE": read(os.path.join(nnu.ROOT, "NOTICE"), "rb")}):
        bad.append("file: a changed licence text, or its words in another file, passed")

    if kconfig_hits("CONFIG_LINUX_FDS=16\n# CONFIG_PERSONALITY_LINUX is not set\nCONFIG_USERLAND_NATIVE=y\nCONFIG_LX_MODULE_TOKENS=4\n"
                    "CONFIG_LXTHR_WORK_PAGES=320\nCONFIG_SYSIMAGE_LX_CORE=y\nCONFIG_AZ_MODULE_WINDOW_BASE=0x4000000\n") \
            != ["LINUX_FDS", "LX_MODULE_TOKENS", "LXTHR_WORK_PAGES", "SYSIMAGE_LX_CORE"]:
        bad.append("kconfig: the sizings not found, or an unset line counted")
    if str_hits([b"a native program", b"crates/core/syscall/src/linux.rs", b"LXTHR.ELF", b"IPCTEST.ELFLXHELLO.ELFHELLO.ELF"]) != \
            ["IPCTEST.ELFLXHELLO.ELFHELLO.ELF", "LXTHR.ELF", "crates/core/syscall/src/linux.rs"]:
        bad.append("str: the panic path or the row name not found")
    kinds = {k for k, _ in sym_hits(on_nm)}
    if not {"linux", "fork_copy", "sched::foreign", "signal_state"} <= kinds:
        bad.append(f"sym: markers found {sorted(kinds)}")

    off_dis = """0000000080002400 <azos_syscall::dispatch>:
80002400:      bl 0x80002300 <azos_mm::vmm::map>
80002404:      bl 0x80002100 <azos_sched::scheduler::schedule>
; crates/core/mm/src/vmm.rs:7:9: end of azos_caps::cap_store::fork_source inlined into azos_mm::vmm::map
"""
    layout = (0x80002400, [(".text", 0x80000000, 0x80100000, SHF_ALLOC | SHF_EXECINSTR)], [])
    called = off_dis + "80002408:      bl 0x80002000 <azos_caps::cap_store::fork_source>\n"
    inlined = off_dis + "; crates/core/mm/src/vmm.rs:7:9: azos_caps::cap_store::fork_source inlined into azos_mm::vmm::map\n"

    def whole(exc, off_extra="", on_cfg="CONFIG_PERSONALITY_LINUX=y\n", dis=on_dis, onn=on_nm, files=None, offn=off_nm, offd=off_dis):
        r = Run(exc)
        check_isa(r, "aarch64", offn + off_extra, onn, [b"native"], [b"linux.rs"], "CONFIG_USERLAND_NATIVE=y\n",
                  on_cfg, vol_clean if files is None else files, dis, offd, layout)
        return r
    r = whole([("call", "*", re.compile(r"fork_source$"), "caps-syscall", "kept for the test")])
    if r.red or r.unused(["aarch64"]):
        bad.append(f"whole: a clean OFF with its exception is red: {r.red} {r.unused(['aarch64'])}")
    r = whole([])
    if not any("fork_source" in m for m in r.red):
        bad.append("whole: the leftover reached only from the personality passed")
    for how, text in (("calls", called), ("inlines", inlined)):
        if any("fork_source" in m for m in whole([], offd=text).red):
            bad.append(f"whole: a function OFF's native code {how} is a trace")
    if not any("records no inlining" in m for m in whole([], offd=off_dis.replace(" inlined into ", " ")).red):
        bad.append("control: an OFF kernel without debug info passed")
    r = whole([], offd="")
    if not any("graph is unreadable" in m and "OFF" in m for m in r.red):
        bad.append("control: an OFF graph that reaches nothing passed")
    r = whole([("call", "*", re.compile(r"fork_source$"), "caps-syscall", "x"),
               ("str", "*", re.compile("never"), "caps-syscall", "stale")])
    if not r.unused(["riscv64", "aarch64", "x86_64"]) or r.unused(["riscv64"]):
        bad.append("exceptions: a stale `*` row not red on the three ISAs, or red on one")
    r = whole([("call", "*", re.compile(r"fork_source$"), "o", "x")],
              off_extra="\n0000000080005000 0000000000000040 T azos_syscall::linux::leftover")
    if not any("linux::leftover" in m and "sym" in m for m in r.red):
        bad.append("whole: an injected linux:: symbol passed")
    r = whole([("call", "*", re.compile(r"fork_source$"), "o", "x")], on_cfg="CONFIG_USERLAND_NATIVE=y\n",
              dis="", onn=off_nm)
    if len([m for m in r.red if "control" in m]) < 4:
        bad.append(f"control: an ON kernel without the personality passed: {r.red}")
    r = whole([], offn=on_nm)
    if not any("functions OFF lacks" in m for m in r.red):
        bad.append("control: an OFF kernel equal to ON passed the differential's control")
    r = whole([("call", "*", re.compile(r"fork_source$"), "o", "x")], files={"CONFIG.INI": b"x=1\n"})
    if not any("no program" in m for m in r.red):
        bad.append("volume: a volume without programs passed")
    import tempfile
    with tempfile.TemporaryDirectory() as t:
        p = os.path.join(t, "e.tsv")
        with open(p, "w") as fh:
            fh.write("# c\ncall\t*\tx\towner\treason\nstr\t*\ty\t\treason\nsym\tmips\tz\to\tr\nbogus\t*\tq\to\tr\n")
        rows, errs = read_exceptions(p)
        if len(rows) != 1 or len(errs) != 3:
            bad.append(f"exceptions file: {len(rows)} rows, {len(errs)} errors (no owner, bad isa, bad kind)")
    rows, errs = read_exceptions()
    bad += errs
    if bad:
        print("linux_off_proof self-test: " + "; ".join(bad))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
