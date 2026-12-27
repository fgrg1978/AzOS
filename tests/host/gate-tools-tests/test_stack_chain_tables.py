# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Host tests of the function-pointer tables tools/lint/stack_chain.py follows.  Run: python3 tests/host/gate-tools-tests/test_stack_chain_tables.py"""
import os
import struct
import sys
import unittest

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../.."))
sys.path.insert(0, os.path.join(ROOT, "tools/lint"))
sys.path.insert(0, os.path.join(ROOT, "tools/lib"))
import stack_chain  # noqa: E402

TABLE = 0x1000


def elf(rela, syms=()):
    """A little-endian ELF64 with a 32-byte table of zeros at `TABLE`, `rela` entries (where, info, addend) on it and a
    symbol table of `syms` values (index 0 is the null symbol)."""
    def sh(kind, addr, off, size, link=0):
        return struct.pack("<IIQQQQIIQQ", 0, kind, 0, addr, off, size, link, 0, 8, 0)
    data = bytes(32)
    relas = b"".join(struct.pack("<QQq", w, i, a) for w, i, a in rela)
    symtab = bytes(24) + b"".join(struct.pack("<IBBHQQ", 0, 0, 0, 0, v, 0) for v in syms)
    body_at = 64
    layout = [data, relas, symtab]
    offs, at = [], body_at
    for part in layout:
        offs.append(at)
        at += len(part)
    shoff = at
    heads = (sh(0, 0, 0, 0) + sh(1, TABLE, offs[0], len(data)) + sh(4, 0, offs[1], len(relas), 3)
             + sh(2, 0, offs[2], len(symtab)))
    head = b"\x7fELF" + bytes([2, 1, 1]) + bytes(9) + struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0, 0, shoff, 0, 64, 0, 0, 64, 4, 0)
    return head + b"".join(layout) + heads


class Words(unittest.TestCase):
    def test_relative_and_symbol_entries_give_the_addresses(self):
        image = elf([(TABLE, 8, 0x5000), (TABLE + 8, (1 << 32) | 1, 0x10), (TABLE + 16, 8, 0x6000)], syms=(0x7000,))
        self.assertEqual(stack_chain.elf_words(image, TABLE, 32), [0x5000, 0x7010, 0x6000, 0])

    def test_entries_elsewhere_are_not_the_table(self):
        image = elf([(TABLE + 32, 8, 0x5000), (TABLE + 4, 8, 0x6000)])
        self.assertEqual(stack_chain.elf_words(image, TABLE, 32), [0, 0, 0, 0])

    def test_a_range_no_section_holds_reads_nothing(self):
        self.assertEqual(stack_chain.elf_words(elf([]), TABLE + 16, 32), [])
        self.assertEqual(stack_chain.elf_words(b"not an elf", TABLE, 32), [])


class Chain(unittest.TestCase):
    """Canary: without the table's edge the deep handler is outside the chain, as the syscall handlers were."""

    def owner(self, addr):
        return {0x5000: "handler", 0x6000: "small"}.get(addr)

    def test_the_table_puts_its_handlers_under_its_caller(self):
        graph = {"entry": {"dispatch_slow"}, "dispatch_slow": set()}
        frames = {"entry": 100, "dispatch_slow": 50, "handler": 20000, "small": 10}
        self.assertEqual(stack_chain.chain(graph, frames, "entry").depth, 150)
        graph["dispatch_slow"] |= stack_chain.table_targets([0x5000, 0x6000, 0, 0x9999], self.owner)
        c = stack_chain.chain(graph, frames, "entry")
        self.assertEqual(c.depth, 20150)
        self.assertEqual(c.path, ["entry", "dispatch_slow", "handler"])

    def test_the_syscall_table_is_followed(self):
        self.assertIn(("azos_syscall::dispatch::SYSCALL_TABLE", "azos_syscall::dispatch::dispatch_slow"), stack_chain.TABLES)


if __name__ == "__main__":
    unittest.main()
