// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

.pushsection .rodata.x86_ap_trampoline, "a"
.balign 16
.code16
.globl x86_ap_trampoline_start
.globl x86_ap_trampoline_end
x86_ap_trampoline_start:
    cli
    cld
    movw %cs, %ax
    movw %ax, %ds
    // ESP is 0 and paging is off, so no `call` or `push` until the 64-bit stack exists.
    movzwl %ax, %ebp
    shll $4, %ebp
    lgdtl x86_ap_tr_gdtr - x86_ap_trampoline_start
    movl %cr0, %eax
    orl $1, %eax                        // PE
    movl %eax, %cr0
    ljmpl *x86_ap_tr_far32 - x86_ap_trampoline_start

// Patched by `smp::install`. Zero in the image.
.balign 8
.globl x86_ap_tr_gdtr, x86_ap_tr_far32, x86_ap_tr_far64, x86_ap_tr_cr3, x86_ap_tr_la57
x86_ap_tr_gdtr:                         // limit; base = this page + (gdt - start)
    .word x86_ap_gdt_end - x86_ap_gdt - 1
    .long 0
x86_ap_tr_far32:                        // m16:32 of the 32-bit stage
    .long 0
    .word 0x18
x86_ap_tr_far64:                        // m16:32 of the 64-bit hop
    .long 0
    .word 0x08
x86_ap_tr_cr3:
    .long 0
x86_ap_tr_la57:
    .long 0

.balign 8
.globl x86_ap_gdt
x86_ap_gdt:
    .quad 0
    .quad 0x00AF9A000000FFFF            // 0x08: 64-bit code
    .quad 0x00CF92000000FFFF            // 0x10: flat 4 GiB data
    .quad 0x00CF9A000000FFFF            // 0x18: flat 4 GiB 32-bit code
x86_ap_gdt_end:

.code32
.globl x86_ap_start32
x86_ap_start32:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movl %cr4, %eax
    orl $(1 << 5), %eax                 // PAE
    // CR4.LA57 cannot change in long mode, so a 5-level AP sets it here.
    cmpl $0, (x86_ap_tr_la57 - x86_ap_trampoline_start)(%ebp)
    je 2f
    orl $(1 << 12), %eax                // LA57
2:  movl %eax, %cr4
    movl (x86_ap_tr_cr3 - x86_ap_trampoline_start)(%ebp), %eax
    movl %eax, %cr3
    movl $0xC0000080, %ecx              // EFER
    rdmsr
    orl $((1 << 8) | (1 << 11)), %eax   // LME | NXE
    wrmsr
    movl %cr0, %eax
    orl $((1 << 31) | (1 << 16)), %eax  // PG | WP
    movl %eax, %cr0
    ljmpl *(x86_ap_tr_far64 - x86_ap_trampoline_start)(%ebp)

.code64
.globl x86_ap_start64
x86_ap_start64:
    // Leave this page before the kernel CR3, which maps no low RAM.
    movabsq $x86_ap_start64_high, %rax
    jmpq *%rax
x86_ap_trampoline_end:
.popsection

.pushsection .text.x86_ap, "ax"
.code64
.globl x86_ap_start64_high
x86_ap_start64_high:
    // A SIPI leaves RSP 0, and the far return below needs a stack. One shared stack is safe:
    // one AP runs this at a time, since the boot CPU waits for the ack written after the last push.
    leaq X86_AP_STACK_TOP(%rip), %rsp
    lidt x86_early_idtr(%rip)
    leaq X86_AP_BOOT(%rip), %rsi
    movq {off_cr3}(%rsi), %rax
    movq %rax, %cr3
    movq {off_cr4}(%rsi), %rax
    movq %rax, %cr4
    movl $0xC0000080, %ecx
    movl {off_efer}(%rsi), %eax
    movl {off_efer}+4(%rsi), %edx
    wrmsr
    movq {off_cr0}(%rsi), %rax
    movq %rax, %cr0
    lgdt {off_gdtr}(%rsi)
    lidt {off_idtr}(%rsi)
    pushq {off_cs}(%rsi)
    leaq 1f(%rip), %rax
    pushq %rax
    lretq
1:  movq {off_ss}(%rsi), %rax
    movw %ax, %ss
    movw %ax, %ds
    movw %ax, %es
    xorl %eax, %eax
    movw %ax, %fs
    movw %ax, %gs
    movq {off_entry}(%rsi), %rax
    movq {off_arg}(%rsi), %rdi
    // Ack: the block is consumed; the boot CPU may reuse it.
    leaq 1(%rdi), %rcx
    movq %rcx, {off_ack}(%rsi)
    jmpq *%rax
.popsection
