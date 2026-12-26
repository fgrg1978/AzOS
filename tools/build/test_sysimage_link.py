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
import sysimage_jump as jump  # noqa: E402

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
HOOK = ("program_hook", WEAK, FUNC, 4, True)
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

    def test_image_follows_the_program(self):
        """The program's segments start at the image base and the image at its own place, whatever either holds."""
        script = link.layout(0x100_0000, ["_start"], 0x20_0000)
        order = [script.index(f"  {s} :") for s in (".note.azos.abi", link.pk.NOTE_ROOM, ".rodata", ".text", ".data.rel.ro", ".data", ".bss",
                                                    ".sysimg.rodata", ".sysimg.text", ".sysimg.calls", ".sysimg.data", ".sysimg.bss")]
        self.assertEqual(order, sorted(order))
        self.assertEqual(re.findall(r"^  \. = (0x\w+)", script, re.M), ["0x200000", "0x1000000"])
        self.assertIn(".sysimg.rodata : AT(0x1000000) {", script)
        self.assertIn("ASSERT(__sysimg_own_end < 0x1000000", script)

    def test_upcall_slots_have_their_own_pages(self):
        """The kernel seals the pages of the slots and of the image's vDSO word, so the image's writable data starts on another one."""
        script = link.layout(0x100_0000, ["_start"], 0x20_0000)
        page = r"  \. = ALIGN\(CONSTANT\(MAXPAGESIZE\)\);\n"
        self.assertRegex(script, page + r"  \.sysimg\.calls : \{ KEEP\(\*sysimage-up\.o\(\.data\.\*\)\) \}\n"
                         r"  \.sysimg\.vdso : \{ KEEP\(\*sysimage\.o\(\.sysimg\.vdso\)\) BYTE\(0\) \}\n" + page + r"  \.sysimg\.data : \{ KEEP\(\*sysimage\.o\(")

    def test_note_room_comes_before_what_grows(self):
        script = link.layout(0x100_0000, ["_start"], 0x20_0000)
        room = script.index(f"  {link.pk.NOTE_ROOM} : ")
        self.assertEqual(script[room:script.index("\n", room)].count("QUAD(0)") * 8, link.pk.NOTE_ROOM_LEN)
        for grows in (".dynsym", ".gnu.hash", ".dynstr", ".rela.dyn", ".relr.dyn", ".rodata", ".eh_frame"):
            self.assertLess(room, script.index(f"  {grows} :"), grows)

    def test_table_starts_the_window(self):
        body = link.layout(0x100_0000, ["main"], 0x20_0000)
        body = body[body.index("  .sysimg.rodata :"):]
        self.assertEqual(re.findall(r"KEEP\(\*sysimage\.o\(([^ )]+)", body)[:2], [link.TABLE, ".rodata"])

    def test_either_side_has_room(self):
        """With the image anywhere in the kernel's low area, the program fits below it or above it."""
        low, high = 0x20_0000, 0x200_0000
        for at in range(low, high - link.SPAN + 1, 0x1000):
            self.assertTrue(at - low >= link.OWN_SPAN or high - (at + link.SPAN) >= link.OWN_SPAN, hex(at))

    def test_code_is_told_from_data(self):
        text = bytearray(obj([strong(HOOK), ("main", GLOBAL, 0, 0, False)]))
        self.assertEqual(link.code_defs(bytes(text)), set())
        shoff, = struct.unpack_from("<Q", text, 0x28)
        struct.pack_into("<Q", text, shoff + 64 + 8, 6)
        self.assertEqual(link.code_defs(bytes(text)), {HOOK[0]})

    def test_jumps_hold_no_distance(self):
        """Each stub opens with the landing pad of its ISA and reads its target from its own slot, a word the kernel can move."""
        pads = {"riscv64": 0x17.to_bytes(4, "little"), "aarch64": 0xD503245F.to_bytes(4, "little"), "x86_64": b"\xf3\x0f\x1e\xfa"}
        for isa, pad in pads.items():
            jumps = [("f", "f.sysimg", False, False), ("g", "g.sysimg", True, True)]
            data = link.jump_object(isa, 0, jumps, ".text.call", ".data.rel.ro.call")
            abs64 = jump.ISAS[isa][1]
            sh, names = link.headers_of(data)
            title = lambda s: data[sh[names][4] + s[0]:data.index(b"\0", sh[names][4] + s[0])].decode()
            by_name = {title(s): s for s in sh}
            symtab = next(s for s in sh if s[1] == 2)
            strings = sh[symtab[6]][4]

            def symbol(i):
                name, info, _, section = struct.unpack_from("<IBBH", data, symtab[4] + 24 * i)
                return data[strings + name:data.index(b"\0", strings + name)].decode(), info >> 4, section

            relocs = lambda section: [struct.unpack_from("<QII", data, o) for o in range(section[4], section[4] + section[5], 24)]
            for i, (name, target, name_weak, target_weak) in enumerate(jumps):
                code, slot = by_name[f".text.call.{i}"], by_name[f".data.rel.ro.call.{i}"]
                self.assertEqual((code[2], slot[2], slot[5]), (6, 3, 8), isa)
                self.assertTrue(data[code[4]:code[4] + code[5]].startswith(pad), isa)
                (at, kind, sym), = relocs(by_name[f".rela.data.rel.ro.call.{i}"])
                self.assertEqual((at, kind, symbol(sym)[:2]), (0, abs64, (target, WEAK if target_weak else GLOBAL)), isa)
                here = {sh.index(code), sh.index(slot)}
                self.assertTrue(all(symbol(sym)[2] in here for _, _, sym in relocs(by_name[f".rela.text.call.{i}"])), isa)
                self.assertEqual(bindings(data)[name], WEAK if name_weak else GLOBAL, isa)


if __name__ == "__main__":
    unittest.main()
