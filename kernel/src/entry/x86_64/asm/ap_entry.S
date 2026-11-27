// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// 64-bit, IRQs off, %rdi = CPU id, no stack. `AZOS_SECONDARY_SP` is physical (add the direct-map base). 0 parks.

.pushsection .text.x86_secondary, "ax"
.code64
.globl _secondary_start
_secondary_start:
    endbr64                             // CFI landing pad (Kconfig X86_CET_IBT)
    cli
    cmpq ${max_harts}, %rdi
    jae 2f
    leaq AZOS_SECONDARY_SP(%rip), %rax
    movq (%rax,%rdi,8), %rsp
    testq %rsp, %rsp
    jz 2f
    movabsq ${dmb}, %rax
    addq %rax, %rsp
    xorl %ebp, %ebp
    call x86_64_secondary_entry
2:  cli
    hlt
    jmp 2b
.popsection
