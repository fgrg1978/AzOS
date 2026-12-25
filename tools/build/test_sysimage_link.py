#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Host test of the system-image linker (tools/build/sysimage_link.py) on made-up
objects, records and scripts. It runs no compiler and no linker.

    python3 tools/build/test_sysimage_link.py      (exit 0 = all pass)
"""
import contextlib
import importlib.util
import io
import os
import re
import struct
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

_spec = importlib.util.spec_from_file_location("sysimage_link", os.path.join(azos_tools.ROOT, "tools/build/sysimage_link.py"))
link = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(link)

GLOBAL, WEAK, OBJECT, FUNC = link.STB_GLOBAL, link.STB_WEAK, link.STT_OBJECT, link.STT_FUNC
SYSROOT = "/out/sdk/aarch64/sysroot/lib/rustlib/aarch64-unknown-azos/lib"
CALL26 = 283


def obj(symbols, relocs=()):
    """An AArch64 object: `.text`, its relocations `(offset, symbol index)` and the symbols
    `(name, binding, type, size, defined)`, numbered from 1."""
    strings, syms = b"\0", bytes(24)
    for name, bind, ty, size, defined in symbols:
        syms += struct.pack("<IBBHQQ", len(strings), bind << 4 | ty, 0, int(defined), 0, size)
        strings += name.encode() + b"\0"
    rela = b"".join(struct.pack("<QQq", at, sym << 32 | CALL26, 0) for at, sym in relocs)
    names = b"\0.text\0.rela.text\0.symtab\0.strtab\0.shstrtab\0"
    body, at = bytearray(64), {}
    for key, blob in (("text", bytes(64)), ("rela", rela), ("sym", syms), ("str", strings), ("names", names)):
        body += bytes(-len(body) % 8)
        at[key] = (len(body), len(blob))
        body += blob
    body += bytes(-len(body) % 8)
    shoff = len(body)
    for name, ty, key, links, info, entry in ((0, 0, None, 0, 0, 0), (1, 1, "text", 0, 0, 0), (7, 4, "rela", 3, 1, 24),
                                              (18, 2, "sym", 4, 1, 24), (26, 3, "str", 0, 0, 0), (34, 3, "names", 0, 0, 0)):
        off, size = at.get(key, (0, 0))
        body += struct.pack("<IIQQQQIIQQ", name, ty, 0, 0, off, size, links, info, 8, entry)
    struct.pack_into("<16sHHIQQQIHHHHHH", body, 0, b"\x7fELF\x02\x01\x01" + bytes(9), 1, 0xB7, 1, 0, 0, shoff, 0, 64, 0, 0, 64, 6, 5)
    return bytes(body)


def archive(*members):
    out = b"!<arch>\n"
    for name, data in members:
        out += f"{name:<16}{0:<12}{0:<6}{0:<6}{644:<8}{len(data):<10}`\n".encode() + data + b"\n" * (len(data) & 1)
    return out


def bindings(data):
    return {n: b for _, n, b, _, _ in link.global_defs(data)}


STATE = ("azos_startup_state_1", WEAK, OBJECT, 48, True)
HOOK = ("azos_program_adopt_vdso", WEAK, FUNC, 4, True)
IMAGE = obj([STATE, HOOK, ("std_only", GLOBAL, FUNC, 8, True), ("main", GLOBAL, 0, 0, False)], [(0, 2), (4, 3), (8, 4)])


def strong(symbol, **change):
    name, _, ty, size, _ = symbol
    return (name, GLOBAL, change.get("ty", ty), change.get("size", size), True)


class SysimageLink(unittest.TestCase):
    def test_std_program_is_told(self):
        std = ["a.o", f"{SYSROOT}/libstd-17ce84e40a2195b8.rlib"]
        self.assertTrue(link.is_std(std))
        self.assertFalse(link.is_std(["a.o", "/out/target/deps/libazos_libsys-1.rlib"]))
        self.assertFalse(link.is_std(["a.o", "/out/target/deps/libstd-1.rlib"]))
        self.assertFalse(link.is_std(["a.o", f"{SYSROOT}/libcore-1.rlib"]))

    def test_program_definitions_are_found(self):
        lib = archive(("lib.rmeta/", b"odd"), ("a.o/", obj([strong(STATE)])), ("b.o/", obj([strong(HOOK), ("other", GLOBAL, FUNC, 1, True)])))
        self.assertEqual(link.overrides(IMAGE, {"lib": lib}), ([HOOK[0]], [STATE[0]]))
        self.assertEqual(link.overrides(IMAGE, {"lib": obj([STATE])}), ([], []))

    def test_other_size_is_refused(self):
        for wrong in (strong(STATE, size=56), strong(STATE, ty=FUNC), strong(HOOK, ty=OBJECT)):
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                link.overrides(IMAGE, {"lib": obj([wrong])})

    def test_program_static_turns_weak(self):
        lib = archive(("odd/", b"odd"), ("a.o/", obj([strong(STATE), strong(HOOK)])))
        new = link.weakened(lib, [STATE[0]])
        self.assertEqual(bindings(new), {STATE[0]: WEAK, HOOK[0]: GLOBAL})
        self.assertEqual(len(new), len(lib))

    def test_image_calls_the_program(self):
        new = link.call_out(IMAGE, {HOOK[0]: "__sysimg_up_7"})
        sh, _ = link.headers_of(new)
        symtab, rela = sh[3], sh[2]
        strings = sh[symtab[6]][4]
        targets = []
        for o in range(rela[4], rela[4] + rela[5], 24):
            sym = struct.unpack_from("<Q", new, o + 8)[0] >> 32
            name, _, _, section = struct.unpack_from("<IBBH", new, symtab[4] + 24 * sym)
            at = strings + name
            targets.append((new[at:new.index(b"\0", at)].decode(), section))
        self.assertEqual(targets, [("__sysimg_up_7", 0), ("std_only", 1), ("main", 0)])
        self.assertEqual(bindings(new)[HOOK[0]], WEAK)
        self.assertEqual(link.call_out(IMAGE, {}), IMAGE)

    def test_main_is_an_upcall(self):
        self.assertTrue(link.is_upcall("main") and link.is_upcall("_start"))
        self.assertFalse(link.is_upcall("azos_cap_close"))

    def test_std_window_comes_first(self):
        for isa in ("riscv64", "aarch64", "x86_64"):
            script = link.layout(isa, 0x20_0000, 0x20_1000, ["main"], True)
            order = [script.index(f"  {s} :") for s in (".note.azos.abi", ".sysimg.rodata", ".sysimg.text", ".sysimg.data",
                                                        ".sysimg.bss", ".rodata", ".text", ".data.rel.ro", ".data")]
            self.assertEqual(order, sorted(order), isa)
            self.assertEqual(re.findall(r"^  \. = (0x\w+);", script, re.M), ["0x200400", "0x201000"])
            self.assertIn("KEEP(*sysimage.o(.note.azos.abi)) *(.note.azos.abi)", script)
            self.assertIn(".sysimg.rodata : AT(0x201000) {", script)
            self.assertNotIn("reach the system-image window", script)

    def test_table_starts_the_window(self):
        for window_first in (True, False):
            script = link.layout("aarch64", 0x20_0000, 0x30_0000, ["main"], window_first)
            body = script[script.index("  .sysimg.rodata :"):]
            self.assertEqual(re.findall(r"KEEP\(\*sysimage\.o\(([^ )]+)", body)[:2], [link.TABLE, ".rodata"])

    def test_leaf_window_stays_last(self):
        script = link.layout("aarch64", 0x20_0000, 0x30_0000, ["_start"])
        self.assertLess(script.index("  .text :"), script.index("  .sysimg.rodata :"))
        self.assertIn("ASSERT(__sysimg_own_end <= 0x300000", script)


if __name__ == "__main__":
    unittest.main()
