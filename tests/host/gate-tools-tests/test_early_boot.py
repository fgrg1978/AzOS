#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""tools/gate/early_boot.py on listings of the three entries: the real shape passes, and each way to run Rust too early fails."""
import os
import sys
import unittest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
sys.path.insert(0, os.path.join(REPO, "tools/gate"))
import early_boot as eb  # noqa: E402

RELA = """
0000000000009000 g       .rela.dyn	0000000000000000 __rela_start
0000000000009900 g       .rela.dyn	0000000000000000 __rela_end
"""
RELOCATIONS = "OFFSET           TYPE                     VALUE\n0000000000007008 R_ANY_RELATIVE        *ABS*+0x5000\n"
RV = (243, RELA + """
0000000000000100 l       .text.boot	0000000000000000 relocate_in_place
0000000000000114 l       .text.boot	0000000000000000 relocated_in_place
0000000000000040 g       .text.boot	0000000000000196 _start
""", """
      40:      	j	0x48 <_start+0x8>
      44: 00 00 00 00  	.word	0x00000000
      48:      	bnez	t2, 0x130 <secondary_halt>
      50:      	nop
      54:      	auipc	t0, 0x9
     100:      	bgeu	t0, t1, 0x114 <relocated_in_place>
     104:      	ld	t5, 0x0(t0)
     106:      	bltu	t5, t2, 0x110 <relocate_in_place+0x10>
     108:      	ld	t6, 0x10(t0)
     10c:      	sd	t6, 0x0(t5)
     110:      	addi	t0, t0, 0x18
     112:      	j	0x100 <relocate_in_place>
     114:      	auipc	ra, 0x3
     118:      	jalr	-0x14(ra) <riscv64_early_kaslr>
     130:      	wfi
     134:      	j	0x130 <secondary_halt>
""")
A64 = (183, RELA + """
0000000000000100 l       .text.boot	0000000000000000 relocate_in_place
0000000000000124 l       .text.boot	0000000000000000 relocated_in_place
0000000000000040 g       .text.boot	0000000000000196 _start
0000000000002000 g       .text	0000000000000000 _azos_drop_to_el1
0000000000003000 g     F .text	0000000000000028 aarch64_early_mmu_init
0000000000003100 g     F .text	0000000000000008 aarch64_early_ttbr1_alias
0000000000003200 g     F .text	0000000000000008 aarch64_secondary_ttbr1_attach
0000000000003300 l     F .text	0000000000000008 .hidden _RNv4leaf
0000000000003400 l     F .text	0000000000000008 _RNvNtCs1_4core9panicking18panic_bounds_check
0000000000003500 g       .text	0000000000000000 azos_early_print
""", """
      40:      	b	0x48 <_start+0x8>
      44:      	udf	#0x0
      48:      	adrp	x9, 0x7000 <DATA>
      4c:      	ldr	x10, [x9, #0x10]
      50:      	bl	0x2000 <_azos_drop_to_el1>
      54:      	bl	0x3000 <aarch64_early_mmu_init>
      58:      	nop
      5c:      	ldr	x2, 0x60 <_kernel_link_pa_word>
      60:      	b	0x100 <relocate_in_place>
     100:      	cmp	x0, x1
     104:      	b.hs	0x124 <relocated_in_place>
     108:      	ldp	x5, x6, [x0], #0x10
     10c:      	cmp	x6, x4
     110:      	b.ne	0x100 <relocate_in_place>
     114:      	add	x7, x7, x2
     118:      	str	x7, [x5]
     120:      	b	0x100 <relocate_in_place>
     124:      	bl	0x3800 <aarch64_early_kaslr>
    3000:      	paciasp
    3004:      	bl	0x3300 <_RNv4leaf>
    3008:      	cbz	x0, 0x3018 <aarch64_early_mmu_init+0x18>
    300c:      	bl	0x3500 <azos_early_print>
    3010:      	retaa
    3018:      	adr	x2, 0x7008 <WORD>
    301c:      	b	0x3024 <aarch64_early_mmu_init+0x24>
    3020:      	ret
    3024:      	bl	0x3400 <_RNvNtCs1_4core9panicking18panic_bounds_check>
    3100:      	nop
    3104:      	ret
    3200:      	nop
    3204:      	ret
    3300:      	nop
    3304:      	ret
""")
X86 = (62, RELA + """
0000000000000100 l       .text	0000000000000000 relocate_in_place
0000000000000124 l       .text	0000000000000000 relocated_in_place
0000000000000040 g       .text	0000000000000000 long_entry
0000000000002000 l       .text	0000000000000000 early_idt_load
""", """
      40:      	callq	0x2000 <early_idt_load>
      45:      	leaq	0x8fb4(%rip), %rax # 0x9000 <__rela_start>
      50:      	nop
     100:      	cmpq	%rcx, %rax
     103:      	jae	0x124 <relocated_in_place>
     105:      	movq	(%rax), %r8
     108:      	subq	%rdi, %r8
     10b:      	jb	0x11c <relocate_in_place+0x1c>
     10d:      	cmpq	$0x8, 0x8(%rax)
     112:      	jne	0x11c <relocate_in_place+0x1c>
     114:      	movq	0x10(%rax), %r9
     118:      	movq	%r9, (%r8)
     11c:      	addq	$0x18, %rax
     120:      	jmp	0x100 <relocate_in_place>
     124:      	callq	0x3000 <x86_64_early_kaslr>
     129:      	jmpq	*%rax
""")


def check(kernel, relocations=RELOCATIONS):
    machine, table, listing = kernel

    def disassemble(first, end):
        lines = [t for t in listing.splitlines() if ":" in t]
        return "\n".join(t for t in lines if first <= int(t.split(":")[0], 16) < end)
    return eb.check(eb.ISAS[machine], table, lambda: relocations, disassemble)


def swap(kernel, old, new, part=2):
    assert kernel[part].count(old) == 1, old
    return tuple(p.replace(old, new) if i == part else p for i, p in enumerate(kernel))


def put(kernel, insn):
    """The kernel with `insn` before its loop, in place of the first `nop`."""
    nop = next(t for t in kernel[2].splitlines() if t.endswith("nop"))
    return swap(kernel, nop, nop[:-3] + insn)


class EarlyBoot(unittest.TestCase):
    def refused(self, kernel, why, **kw):
        got = check(kernel, **kw)
        self.assertTrue(any(why in line for line in got), (kernel[0], why, got))

    def test_entry_relocates_first(self):
        for k in (RV, A64, X86):
            self.assertEqual(check(k), [], k[0])

    def test_calls_before_loop_fail(self):
        early = {RV: ("jalr	-0x14(ra) <rust>", "jal	0x3000 <rust>", "jr	t2", "ret"),
                 A64: ("bl	0x3300 <_RNv4leaf>", "bl	0x3100 <aarch64_early_ttbr1_alias>", "blr	x8", "br	x8", "ret"),
                 X86: ("callq	0x3000 <rust>", "callq	*%rax", "jmpq	*%rax", "retq")}
        in_loop = {RV: "addi	t0, t0, 0x18", A64: "add	x7, x7, x2", X86: "subq	%rdi, %r8"}
        for k, insns in early.items():
            for insn in insns:
                self.refused(put(k, insn), "a call or an indirect jump")
                self.refused(swap(k, in_loop[k], insn), "a call or an indirect jump")
        for k, insns in {RV: ("j	0x3000 <rust>", "beqz	t1, 0x3000 <rust>"), A64: ("b	0x3000 <rust>", "cbnz	w9, 0x3000 <rust>"),
                         X86: ("jmp	0x3000 <rust>", "jne	0x3000 <rust>")}.items():
            for insn in insns:
                self.refused(put(k, insn), "leaves the entry code")

    def test_loads_before_loop_fail(self):
        for k, insns in {RV: ("ld	t0, 0x8(t0)",), X86: ("movq	0x7008(%rip), %rax", "cmpq	$0x0, (%rax)"),
                         A64: ("ldr	x10, [x9, #0x8]", "ldr	x10, [x8]", "ldrb	w10, [x9, x8]")}.items():
            for insn in insns:
                self.refused(put(k, insn), "a load, maybe of a word not relocated yet")
        self.assertEqual(check(put(X86, "movq	%rax, (%rdx)")), [])

    def test_missing_loop_fails(self):
        for k in (RV, A64, X86):
            bare = "\n".join(t for t in k[1].splitlines() if "_in_place" not in t)
            self.refused((k[0], bare, k[2]), "no relocation loop")
            jump = {RV: "j	", A64: "b	", X86: "jmp	"}[k]
            self.refused(put(k, jump + f"{0x114 if k is RV else 0x124:#x} <relocated_in_place>"), "without the loop")
            self.refused(put(k, jump + "0x40 <start>"), "no path from the entry reaches relocate_in_place")
            fixed = swap((k[0], bare, k[2]), "0000000000009900", "0000000000009000", part=1)
            self.assertEqual(check(fixed, relocations=None), [])
            self.refused(k, "no relocated word was read", relocations="")
            start = eb.ISAS[k[0]].start
            self.refused(swap(k, f" {start}\n", " begin\n", part=1), f"no symbol {start}")

    def test_broken_loop_fails(self):
        for k, store, back, skip, gate in (
                (RV, "sd	t6, 0x0(t5)", "j	0x100 <relocate_in_place>", "0x110 <relocate_in_place+0x10>", "bgeu	t0, t1, 0x114 <relocated_in_place>"),
                (A64, "str	x7, [x5]", "b	0x100 <relocate_in_place>\n     124", "b.ne	0x100 <relocate_in_place>", "b.hs	0x124 <relocated_in_place>"),
                (X86, "movq	%r9, (%r8)", "jmp	0x100 <relocate_in_place>", "jb	0x11c <relocate_in_place+0x1c>", "jae	0x124 <relocated_in_place>")):
            done = "0x114 <relocated_in_place>" if k is RV else "0x124 <relocated_in_place>"
            self.refused(swap(k, store, "nop"), "stores nothing")
            self.refused(swap(k, skip, done if k is RV else skip.split("	")[0] + "	" + done), "leaves the loop before its end")
            self.refused(swap(k, gate, "nop"), "does not open with the branch")
            endless = swap(k, back, back.replace("0x100", "0x10c" if k is RV else "0x108" if k is A64 else "0x105"))
            endless = endless if k is not A64 else swap(endless, "b.ne	0x100", "b.ne	0x108")
            self.refused(endless, "does not come back")

    def test_quiet_rust_needs_no_word(self):
        leaf = "    3300:      	nop"
        for root in ("aarch64_early_mmu_init", "aarch64_early_ttbr1_alias", "aarch64_secondary_ttbr1_attach"):
            self.assertIn(root, eb.ISAS[183].quiet)
        for insn, why in (("adr	x0, 0x7008 <WORD>", "names a relocated word"), ("ldr	x0, 0x7008 <WORD>", "names a relocated word"),
                          ("blr	x8", "an indirect jump"), ("br	x8", "an indirect jump"), ("bl	0x6000 <asm>", "is in no function")):
            self.refused(swap(A64, leaf, leaf[:-3] + insn), why)
        for at in ("3100", "3200"):
            self.refused(swap(A64, f"    {at}:      	nop", f"    {at}:      	blr	x8"), "an indirect jump")
        self.assertEqual(check(swap(A64, leaf, leaf[:-3] + "adr	x0, 0x7010 <DATA>")), [])
        self.refused(swap(A64, "bl	0x3400 <_RNvNtCs1_4core9panicking18panic_bounds_check>", "bl	0x3300 <_RNv4leaf>"), "names a relocated word")
        near = swap(A64, leaf + "\n    3304:      	ret", "    3300:      	adrp	x8, 0x7000 <DATA>\n    3304:      	add	x8, x8, #0x8")
        self.refused(near, "names a relocated word")


if __name__ == "__main__":
    unittest.main()
