// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Ring 3 on a root without the kernel (Kconfig X86_ISOLATE_KERNEL, `mmu::isolate`). Assembled after trap_entry.S, whose symbols and macros it uses.
// `.text.x86_entry` is mapped in both roots at one address, with the IDT and each CPU's entry stacks, GDT and TSS. Nothing else is there while CR3 names
// ring 3's root, so this section touches nothing else on that side of a CR3 write.
// It leaves each frame where the CPU would have put it with the kernel mapped, then joins trap_entry.S. An isolated CPU loads these stubs and this
// `syscall` entry instead of the others; one that is not runs none of this.
// XOR with the flip word goes both ways. A return that forgot to change CR3 ends at the next entry: that one flips onto ring 3's root and double-faults.

.if ISOLATE

.equ PC_SELF,        {pc_self}
.equ PC_IST,         {pc_ist}
.equ PC_ENTRY_FLIP,  {pc_entry_flip}
.equ PC_ENTRY_RSP,   {pc_entry_rsp}
.equ PC_ENTRY_END,   {pc_entry_end}      // the byte past the entry stack of ring 3's traps
.equ CR3_USER_ROOT,  {cr3_user_root}
.equ IST_GO_BACK,    8                   // above an IST stack's first frame: the CR3 to go back to, 0 for the live one
.equ IST_CAME_BY,    16                  // and the entry stack the frame came by

// The frame at rsp goes to the entry stack that ends at rcx, with rax under it, and the CR3 in rdx is what rax holds when the registers are back.
.macro FRAME_TO_ENTRY_STACK
    movq TF_RIP(%rsp), %rax
    movq %rax, -40(%rcx)
    movq TF_CS(%rsp), %rax
    movq %rax, -32(%rcx)
    movq TF_RFLAGS(%rsp), %rax
    movq %rax, -24(%rcx)
    movq TF_RSP(%rsp), %rax
    movq %rax, -16(%rcx)
    movq TF_SS(%rsp), %rax
    movq %rax, -8(%rcx)
    movq R_RAX(%rsp), %rax
    movq %rax, -48(%rcx)
    movq %rdx, R_RAX(%rsp)
    subq $48, %rcx
    movq %rcx, TF_CR2(%rsp)
    RESTORE_REGS
    movq TF_CR2(%rsp), %rsp
.endm

// rax back from the entry stack, and no copy of it left there.
.macro POP_RAX_CLEAN
    popq %rax
    movq $0, -8(%rsp)
.endm

// `VERW_ON_EXIT` without its test: X86_USER_MIT is the kernel's.
.macro VERW_ISOLATED
.if MIT_VERW
    verw entry_verw_sel(%rip)
.endif
.endm

.section .text.x86_entry, "ax", @progbits
.balign 4096
.globl x86_entry_text_start
x86_entry_text_start:

// As `x86_64_vector_entry`.
iso_vector_entry:
.set vec, 0
.rept 256
    .balign STUB_ALIGN
    .set stub_start, .
    endbr64
.if (vec == 8) || ((vec >= 10) && (vec <= 14)) || (vec == 17) || (vec == 21) || (vec == 29) || (vec == 30)
.else
    pushq $0
.endif
    pushq $vec
.if (vec == 2) || (vec == 8)
    jmp iso_ist
.elseif (vec == 1) || (vec == 18)
    jmp iso_off_ist
.else
    jmp iso_trap
.endif
    .org stub_start + STUB_ALIGN, 0xcc
.set vec, vec + 1
.endr

iso_trap:
    testb $3, 24(%rsp)               // the pushed CS: from ring 3?
    jnz iso_from_user
    cmpq $GP_VEC, (%rsp)
    jne 1f
    pushq %rax
    leaq iso_iret_site(%rip), %rax
    cmpq %rax, 24(%rsp)
    popq %rax
    je 2f
1:  jmp trap_common                  // from ring 0: the root and the stack are the kernel's
    // As in `trap_common`: the user `iretq` faulted, and its own frame becomes the frame of a ring-3 #GP.
2:  movq 40(%rsp), %rsp
    pushq $0
    pushq $GP_VEC
iso_from_user:
    swapgs
.if MIT_SWAPGS
    lfence                           // CVE-2019-1125, as in trap_common
.endif
    pushq %rax
    movq %cr3, %rax
    xorq %gs:PC_ENTRY_FLIP, %rax
    movq %rax, %cr3
    movq %rsp, %rax                  // 0 rax, 8 vector, 16 error code, 24-56 the CPU's five words
    movq %gs:PC_KERNEL_RSP, %rsp
    pushq 56(%rax)
    pushq 48(%rax)
    pushq 40(%rax)
    pushq 32(%rax)
    pushq 24(%rax)
    pushq 16(%rax)
    pushq 8(%rax)
    pushq (%rax)
    // Every program reads this stack on a core with the defect: rax, RIP, RFLAGS and RSP go.
    movq $0, (%rax)
    movq $0, 24(%rax)
    movq $0, 40(%rax)
    movq $0, 48(%rax)
    popq %rax
    CLAC_IF_SMAP
    jmp trap_framed

iso_off_ist:
    testb $3, 24(%rsp)
    jnz iso_from_user
// Any root, any GS. The frame is on an IST entry stack, or already on the IST stack itself for as long as the boot CPU's TSS names that one: its second word is 0.
iso_ist:
    cmpq $0, 64(%rsp)
    jne 1f
    jmp ist_common
1:  pushq %rax
    pushq %rcx
    pushq %rdx                       // 0 rdx, 8 rcx, 16 rax, 24 vector, 32 error code, 40-72 the CPU's five words, 80 PerCpu, 88 the IST stack's number
    movq 80(%rsp), %rcx
    movq %cr3, %rax
    testl $CR3_USER_ROOT, %eax       // the kernel's own root never has this bit
    jz 2f
    xorq PC_ENTRY_FLIP(%rcx), %rax
    movq %rax, %cr3
    xorq PC_ENTRY_FLIP(%rcx), %rax   // back to what was read: bit 63 clear, so the way back flushes ring 3's PCID
    jmp 3f
2:  xorl %eax, %eax
3:  movq 88(%rsp), %rdx
    movq PC_IST-8(%rcx,%rdx,8), %rdx
    movq %rax, IST_GO_BACK(%rdx)
    leaq 80(%rsp), %rax
    movq %rax, IST_CAME_BY(%rdx)
    movq %rsp, %rcx
    movq %rdx, %rsp
    pushq 72(%rcx)
    pushq 64(%rcx)
    pushq 56(%rcx)
    pushq 48(%rcx)
    pushq 40(%rcx)
    pushq 32(%rcx)
    pushq 24(%rcx)
    pushq 16(%rcx)
    pushq 8(%rcx)
    pushq (%rcx)
    movq $0, (%rcx)
    movq $0, 8(%rcx)
    movq $0, 16(%rcx)
    movq $0, 40(%rcx)
    movq $0, 56(%rcx)
    movq $0, 64(%rcx)
    popq %rdx
    popq %rcx
    popq %rax
    jmp ist_common

.globl x86_iso_syscall_entry
x86_iso_syscall_entry:
    endbr64                          // CFI landing pad (Kconfig X86_CET_IBT)
    swapgs
    movq %rsp, %gs:PC_ENTRY_RSP
    movq %cr3, %rsp
    xorq %gs:PC_ENTRY_FLIP, %rsp
    movq %rsp, %cr3
    movq %gs:PC_ENTRY_RSP, %rsp
    jmp syscall_on_kernel_root

// Each tail starts with rsp on an entry stack and the root to load in rax.
iso_iret_tail:
    movq %rax, %cr3
    POP_RAX_CLEAN
    VERW_ISOLATED
iso_iret_site:
    iretq

iso_ist_tail:
    movq %rax, %cr3
    POP_RAX_CLEAN
    VERW_ISOLATED
    iretq

.if SYSCALL_LEAN && USE_SYSRET
iso_sysret_tail:
    movq %rax, %cr3
    POP_RAX_CLEAN
    swapgs
    popq %rsp
    VERW_ISOLATED
    sysretq
.endif

.balign 2
entry_verw_sel:
    .word KERNEL_DS
.balign 4096, 0xcc
.globl x86_entry_text_end
x86_entry_text_end:

.section .text
// From `trap_return`, every register in the frame, interrupts off, this task's kernel stack noted.
iso_return:
    movq %cr3, %rdx
    xorq %gs:PC_CR3_FLIP, %rdx
    movq %gs:PC_SELF, %rcx
    addq $PC_ENTRY_END, %rcx
    FRAME_TO_ENTRY_STACK
    swapgs
    jmp iso_iret_tail

// From `ist_common`, the interrupted GS base back in its register.
iso_ist_return:
    movq TF_SIZE+IST_GO_BACK(%rsp), %rdx
    movq TF_SIZE+IST_CAME_BY(%rsp), %rcx
    FRAME_TO_ENTRY_STACK
    jmp iso_ist_tail

.if SYSCALL_LEAN
// From `syscall_return`, whose frame has no rcx and r11.
iso_syscall_return:
    movq TF_RIP(%rsp), %rcx
    movq TF_RFLAGS(%rsp), %r11
.if USE_SYSRET
    testq $RFLAGS_TF_RF, %r11
    jnz 1f
    movq %rcx, %rax
    shrq $47, %rax                   // canonical user RIP (CVE-2012-0217)
    jnz 1f
    movq %gs:PC_SELF, %rdx
    addq $PC_ENTRY_END-16, %rdx
    movq R_RAX(%rsp), %rax
    movq %rax, (%rdx)
    movq TF_RSP(%rsp), %rax
    movq %rax, 8(%rdx)
    movq %rdx, TF_CR2(%rsp)
    movq %cr3, %rax
    xorq %gs:PC_CR3_FLIP, %rax
    movq %rax, R_RAX(%rsp)
    RESTORE_REGS_SYSCALL             // rcx = RIP, r11 = RFLAGS
    movq TF_CR2(%rsp), %rsp
    jmp iso_sysret_tail
.endif
1:  movq %rcx, R_RCX(%rsp)
    movq %r11, R_R11(%rsp)
    jmp iso_return
.endif

// After a CR3 write that dropped a space's kernel PCID: ring 3's PCID of it goes too. Without PCIDs the flip word is positive, and the next return flushes.
// Clobbers rcx and the flags.
.globl x86_64_drop_user_pcid
x86_64_drop_user_pcid:
    cmpq $0, %gs:PC_CR3_FLIP
    jge 1f
    movq %cr3, %rcx
    andl $0xfff, %ecx
    orl ${user_pcid}, %ecx
    pushq $0                         // the INVPCID descriptor: PCID, address
    pushq %rcx
    movl $1, %ecx                    // one context
    invpcid (%rsp), %rcx
    addq $16, %rsp
1:  ret

.section .rodata
.balign 8
.globl x86_iso_vector_stubs
x86_iso_vector_stubs:
.set vec, 0
.rept 256
    .quad iso_vector_entry + vec * STUB_ALIGN
.set vec, vec + 1
.endr

.else
// What cpu_init.rs names, for a kernel built without the isolation. Nothing loads them.
.globl x86_iso_vector_stubs
.set x86_iso_vector_stubs, x86_64_vector_stubs
.globl x86_iso_syscall_entry
.set x86_iso_syscall_entry, syscall_entry
.globl x86_entry_text_start
.set x86_entry_text_start, syscall_entry
.globl x86_entry_text_end
.set x86_entry_text_end, syscall_entry
.endif
