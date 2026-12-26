# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The image table is written only when the kernel can tell each program where its vDSO is: one made-up ELF for each way it cannot."""

from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
TOOL = ROOT / "userspace/image_hashes.py"
sys.path.insert(0, str(ROOT / "tools/image"))
sys.path.insert(0, str(ROOT / "tools/lint"))
import elf_page_perms  # noqa: E402
import sysimage_pack as pk  # noqa: E402

MACHINES = {"riscv64": 0xF3, "aarch64": 0xB7, "x86_64": 0x3E}
MARK = b"\xA7AzOS vDSO base\x5C"
PT_GNU_RELRO = 0x6474E552
BASE, DATA, CALLS = 0x200000, 0x201000, 0x300000


def azos_note(kind):
    return struct.pack("<III8sI", 5, 4, kind, b"AZOS", 1)


def elf(words, machine=0xF3, relro=(DATA, 0x1000), native=True, client=False, notes=()):
    """A program with a headers' page, two pages of data at `DATA` and, for a `client` of a system image, the page at `CALLS` that it
    is called through. `words` are the addresses of its vDSO words, `notes` the types of its AZOS notes beside the ABI note."""
    segments = [(BASE, 0x1000), (DATA, 0x2000)] + ([(CALLS, 0x1000)] if client else [])
    heads, body = [], bytearray(sum(size for _, size in segments))
    at = 0
    for va, size in segments:
        heads.append((pk.PT_LOAD, 4 if va == BASE else 6, at, va, va, size, size, 0x1000))
        for word in words:
            if va <= word < va + size:
                struct.pack_into("<16sQ", body, at + word - va, MARK, 0x20000000)
        at += size
    notes = [azos_note(kind) for kind in ([elf_page_perms.ABI_NOTE_TYPE] if native else []) + list(notes)]
    notes += ([pk.note_bytes(bytes(32), CALLS - 0x1000, 0x1000, 0x1000)] if client else [])
    place = 0x400
    for note in notes:
        body[place:place + len(note)] = note
        heads.append((pk.PT_NOTE, 4, place, BASE + place, BASE + place, len(note), len(note), 4))
        place += 0x80
    if relro:
        heads.append((PT_GNU_RELRO, 4, 0x1000, relro[0], relro[0], relro[1], relro[1], 1))
    if client:
        heads.append((pk.PT_SYSIMAGE_CALLS, 4, 0x3000, CALLS, CALLS, 0x1000, 0x1000, 0x1000))
    struct.pack_into(pk.EHDR, body, 0, b"\x7fELF\x02\x01\x01", 3, machine, 1, BASE, 64, 0, 0, 64, 56, len(heads), 0, 0, 0)
    for i, head in enumerate(heads):
        struct.pack_into(pk.PHDR, body, 64 + 56 * i, *head)
    return bytes(body)


class VdsoWord(unittest.TestCase):
    def table(self, *programs, **images):
        """`(what the tool says, whether it wrote the table)` for `P0.ELF`, `P1.ELF`... and the system `images`."""
        with tempfile.TemporaryDirectory() as tmp:
            args = []
            for name, blob in [(f"P{i}.ELF", p) for i, p in enumerate(programs)] + [(f"--{k}", v) for k, v in images.items()]:
                path = Path(tmp) / (name.strip("-") + ".bin")
                path.write_bytes(blob)
                args.append(f"{name}={path}")
            out = Path(tmp) / "table.rs"
            r = subprocess.run([sys.executable, "-B", str(TOOL), str(out), *args], capture_output=True, text=True)
            self.assertEqual(r.returncode == 0, out.exists(), r.stderr)
            return r.stderr, out.exists()

    def refused(self, blob, *words):
        said, written = self.table(elf([DATA]), blob)
        self.assertFalse(written)
        self.assertIn("P1.ELF", said)
        self.assertNotIn("P0.ELF", said, "only the program at fault is named")
        for word in words:
            self.assertIn(word, said)

    def test_good_programs_are_bound(self):
        for isa, machine in MACHINES.items():
            with self.subTest(isa):
                good = [elf([DATA], machine), elf([DATA + 0xFE0], machine), elf([DATA, DATA + 0x40], machine),
                        elf([CALLS + 0x80], machine, client=True), elf([DATA, CALLS + 0x80], machine, client=True),
                        elf([], machine, relro=None, native=False)]
                self.assertEqual(self.table(*good, sysimage=elf([], machine, native=False), stdimage=elf([], machine, native=False)), ("", True))

    def test_program_without_the_word(self):
        for isa, machine in MACHINES.items():
            with self.subTest(isa):
                self.refused(elf([], machine), "has no word", "older than ABI 1.6")

    def test_word_off_its_alignment(self):
        self.refused(elf([DATA + 0x10]), f"{DATA + 0x10:#x}", "not at a multiple of 32")

    def test_word_in_writable_data(self):
        self.refused(elf([DATA + 0x1000]), f"{DATA + 0x1000:#x}", "not wholly inside PT_GNU_RELRO", "-z relro")
        self.refused(elf([DATA, DATA + 0x1000]), f"{DATA + 0x1000:#x}")
        self.refused(elf([DATA], relro=None), "not wholly inside PT_GNU_RELRO")

    def test_word_across_the_end_of_relro(self):
        for size in (0x10, 0x17):
            self.refused(elf([DATA], relro=(DATA, size)), "not wholly inside PT_GNU_RELRO")
        self.assertEqual(self.table(elf([DATA], relro=(DATA, 0x18))), ("", True))

    def test_word_without_the_abi_note(self):
        self.refused(elf([DATA], native=False), "no AzOS ABI note")

    def test_other_azos_note_is_no_abi_note(self):
        """The kernel asks for the note's type as well as its name."""
        abi = (ROOT / "crates/core/abi/src/lib.rs").read_text()
        self.assertIn(f"pub const ABI_NOTE_TYPE: u32 = {elf_page_perms.ABI_NOTE_TYPE};", abi)
        before_v1, wide_va = 1, 1 << 31 | 4
        for kind, other in [(before_v1, elf([], native=False, notes=[before_v1])), (wide_va, elf([], native=False, notes=[wide_va])),
                            (pk.SYSIMAGE_NOTE_TYPE, elf([], native=False, client=True))]:
            with self.subTest(kind=kind):
                self.assertFalse(elf_page_perms.is_native(other))
                self.refused(other, f"an AzOS note of type {kind:#x} and no AzOS ABI note")
        self.assertEqual(self.table(elf([DATA], notes=[wide_va])), ("", True))

    def test_client_without_the_image_word(self):
        self.refused(elf([DATA], client=True), "PT_SYSIMAGE_CALLS")

    def test_word_left_in_a_shared_image(self):
        for name in ("sysimage", "stdimage"):
            said, written = self.table(elf([DATA]), **{name: elf([DATA], native=False)})
            self.assertFalse(written)
            self.assertIn(f"{name}.bin: the shared image holds a vDSO word", said)

    def test_every_program_at_fault_is_named(self):
        said, _ = self.table(elf([]), elf([DATA]), elf([DATA + 0x10]))
        self.assertEqual([p for p in ("P0.ELF", "P1.ELF", "P2.ELF") if p in said], ["P0.ELF", "P2.ELF"])


if __name__ == "__main__":
    unittest.main()
