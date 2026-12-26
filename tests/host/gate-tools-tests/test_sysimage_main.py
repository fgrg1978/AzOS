# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Link two small aarch64 programs over a standard-library image with the toolchain's own linker. rustc gives the C entry
`main` of a program no landing pad, and the image reaches `main` through an address."""

import argparse
import contextlib
import importlib.util
import io
from pathlib import Path
import struct
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
_spec = importlib.util.spec_from_file_location("sysimage_link", ROOT / "tools/build/sysimage_link.py")
link = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(link)

PAGE = 4096
PAD, PUSH, RET, CALL = 0xD503245F, 0xF81F0FFE, 0xD65F03C0, 0x94000000
CALL26 = 283
ABI_NOTE = struct.pack("<III8sI", 5, 4, 1, b"AZOS", 1)
# The BTI bit of GNU_PROPERTY_AARCH64_FEATURE_1_AND.
MARK = struct.pack("<III4sIIII", 4, 16, 5, b"GNU", 0xC0000000, 4, 1, 0)


def obj(name, words, calls=(), notes=()):
    """An object that defines the function `name` of the instructions `words`. `calls` is `(word index, symbol)`."""
    symbols = [name] + [s for _, s in calls]
    strings = b"\0" + b"".join(s.encode() + b"\0" for s in symbols)
    at = lambda s: strings.index(b"\0" + s.encode() + b"\0") + 1
    symtab = bytes(24) + b"".join(struct.pack("<IBBHQQ", at(s), 0x12 if s == name else 0x10, 0, int(s == name), 0,
                                              4 * len(words) if s == name else 0) for s in symbols)
    rela = b"".join(struct.pack("<QQq", 4 * i, 2 + n << 32 | CALL26, 0) for n, (i, _) in enumerate(calls))
    # name, type, flags, bytes, link, info, alignment, entry size
    sections = [(".text." + name, 1, 6, struct.pack(f"<{len(words)}I", *words), 0, 0, 4, 0),
                (".rela.text." + name, 4, 0x40, rela, 3, 1, 8, 24), (".symtab", 2, 0, symtab, 4, 1, 8, 24),
                (".strtab", 3, 0, strings, 0, 0, 1, 0), (".note.gnu.property", 7, 2, MARK, 0, 0, 8, 0)]
    sections += [(n, 7, 2, b, 0, 0, 4, 0) for n, b in notes]
    names = b"\0" + b"".join(s[0].encode() + b"\0" for s in sections) + b".shstrtab\0"
    sections.append((".shstrtab", 3, 0, names, 0, 0, 1, 0))
    body, table = bytearray(64), bytes(64)
    for title, kind, flags, blob, to, info, align, entry in sections:
        body += bytes(-len(body) % 8)
        table += struct.pack("<IIQQQQIIQQ", names.index(title.encode() + b"\0"), kind, flags, 0, len(body), len(blob), to, info, align, entry)
        body += blob
    body += bytes(-len(body) % 8)
    struct.pack_into("<16sHHIQQQIHHHHHH", body, 0, b"\x7fELF\x02\x01\x01", 1, 0xB7, 1, 0, 0, len(body), 0, 64, 0, 0, 64,
                     len(sections) + 1, len(sections))
    return bytes(body + table)


def link_programs(work, function):
    """The linked programs, `{name: Elf}`. Each defines `function` with no pad, and the library's entry calls `main`."""
    tools = link.Tools()
    std = work / "lib/rustlib/aarch64-unknown-azos/lib/libstd-0.rlib"
    std.parent.mkdir(parents=True)
    (work / "std.o").write_bytes(obj("_azos_entry", [PAD, CALL, RET], [(1, "main")], [(".note.azos.abi", ABI_NOTE)]))
    tools("llvm-ar", "rcs", str(std), str(work / "std.o"))
    clients = {}
    for name in ("ONE.ELF", "TWO.ELF"):
        rec = work / name
        rec.mkdir()
        (rec / "main.o").write_bytes(obj(function, [PUSH] + [RET] * len(name)))
        args = ["-flavor", "gnu", "--image-base=0x200000", "--apply-dynamic-relocs", "--pack-dyn-relocs=relr", str(rec / "main.o"), str(std),
                "-o", str(rec / "static.elf"), "--gc-sections", "-static", "-pie", "--no-dynamic-linker", "-z", "text"]
        tools("rust-lld", *args, "-e", "_azos_entry", f"--defsym={'main=0' if function != 'main' else 'unused=0'}")
        (rec / "why.tsv").write_text("reference\textracted\tsymbol\n")
        clients[name] = (str(rec / "packed.elf"), str(rec), args)
    a = argparse.Namespace(isa="aarch64", page=PAGE, window_kib=1024, work=str(work))
    link.link_image(a, tools, clients, [], str(work / "std"), str(work / "STDIMG.ELF"), [str(std)], set(), True)
    return {name: link.pk.Elf((work / (name + ".elf")).read_bytes()) for name in clients}


class SystemImageMain(unittest.TestCase):
    def test_image_reaches_main_through_a_pad(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name, elf in link_programs(Path(tmp).resolve(), "main").items():
                self.assertTrue(link.pk.marked(elf), name)
                slot = elf.section(".sysimg.calls")[0]
                to = link.pk.relative_words(elf)[slot]
                pad, branch = struct.unpack("<II", elf.read_va(to, 8))
                self.assertEqual((pad, branch >> 26), (PAD, 0b000101), name)
                main = to + 4 + 4 * ((branch & 0x3FFFFFF ^ 0x2000000) - 0x2000000)
                self.assertEqual(struct.unpack("<II", elf.read_va(main, 8)), (PUSH, RET), name)

    def test_program_without_main_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stderr(io.StringIO()) as said:
            with self.assertRaises(SystemExit):
                link_programs(Path(tmp).resolve(), "other")
        self.assertIn("undefined symbol: main", said.getvalue())


if __name__ == "__main__":
    unittest.main()
