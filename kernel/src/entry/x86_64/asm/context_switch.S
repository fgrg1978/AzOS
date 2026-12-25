// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// `old` (rdi) is null when the outgoing task is gone. TaskContext is at offset 0 of Task.
// A store is not reordered with older stores and a CR3 write serializes, so clearing `context_saving` needs no fence.
// Incoming FP loads on the way back to ring 3. A #NM trap could expose the previous task (LazyFP).
// CR3 bit 63 is no-flush. A read never returns it. `task_satp` 0 keeps the live root. Publish AZOS_HART_CR3 before the write.
// The kernel half is in every PML4. `tp` is scheduler bookkeeping (the CPU id is in GS).

.equ CTX_RA,   {ctx_ra}
.equ CTX_SP,   {ctx_sp}
.equ CTX_RBX,  {ctx_rbx}
.equ CTX_RBP,  {ctx_rbp}
.equ CTX_R12,  {ctx_r12}
.equ CTX_R13,  {ctx_r13}
.equ CTX_R14,  {ctx_r14}
.equ CTX_R15,  {ctx_r15}
.equ CTX_PC,   {ctx_pc}
.equ TASK_SATP_OFFSET,       {task_satp_off}
.equ TASK_CTX_SAVING_OFFSET, {context_saving_off}
.equ PC_FP_LIVE, {pc_fp_live}
.equ MIT_THUNK, {mit_thunk}
.equ CET_IBT, {cet_ibt}
.equ ISOLATE, {isolate}

.section .text
.balign 16
.globl context_switch
context_switch:
    endbr64                          // Indirect entry must land on ENDBR64 (X86_CET_IBT).
    cmpq $0, %gs:PC_FP_LIVE
    je 1f
    pushq %rdi
    pushq %rsi
    subq $8, %rsp                    // The call needs 16-byte alignment.
    call x86_64_fp_release           // `old` null: scrubbed, not saved
    addq $8, %rsp
    popq %rsi
    popq %rdi
1:  testq %rdi, %rdi
    jz restore_new_task

    movq %rbx, CTX_RBX(%rdi)
    movq %rbp, CTX_RBP(%rdi)
    movq %r12, CTX_R12(%rdi)
    movq %r13, CTX_R13(%rdi)
    movq %r14, CTX_R14(%rdi)
    movq %r15, CTX_R15(%rdi)
    movq (%rsp), %rax
    movq %rax, CTX_RA(%rdi)
    movq %rax, CTX_PC(%rdi)
    leaq 8(%rsp), %rax               // Saved RSP is the one after this return.
    movq %rax, CTX_SP(%rdi)

restore_new_task:
    movq CTX_RBX(%rsi), %rbx
    movq CTX_RBP(%rsi), %rbp
    movq CTX_R12(%rsi), %r12
    movq CTX_R13(%rsi), %r13
    movq CTX_R14(%rsi), %r14
    movq CTX_R15(%rsi), %r15
    movq CTX_SP(%rsi), %rsp
    movq CTX_PC(%rsi), %rax

    movq TASK_SATP_OFFSET(%rsi), %rcx
    testq %rcx, %rcx
    jz ctx_skip_pt_switch            // No root published yet: keep this one.
    movq %cr3, %rdx
    movq %rcx, %r8
    btrq $63, %r8                    // A CR3 read never returns the no-flush bit.
    cmpq %rdx, %r8
    jne ctx_pt_switch
    // Same root: only a pending flush (word 2: rollover, skipped shootdown, untracked space) reloads it. Bit 63 stays clear.
    movq %gs:0, %r9
    leaq AZOS_TLB_SWITCH_FLUSH(%rip), %r10
    cmpq $2, (%r10,%r9,8)
    jne ctx_skip_pt_switch
    movq %rdx, %cr3
.if ISOLATE
    call x86_64_drop_user_pcid
.endif
    jmp ctx_skip_pt_switch
ctx_pt_switch:
    // Publish before the write. The CPU id is %gs:0.
    movq %gs:0, %r9
    leaq AZOS_HART_CR3(%rip), %r10
    movq %r8, (%r10,%r9,8)
    // 0 in AZOS_TLB_SWITCH_FLUSH keeps the PCID (CR3 bit 63). Otherwise the write drops it.
    // Bit 63 is set only when CR4.PCIDE is. A rollover already flushed every PCID.
    movq %r8, %rcx
    leaq AZOS_TLB_SWITCH_FLUSH(%rip), %r10
    cmpq $0, (%r10,%r9,8)
    jne 1f
    btsq $63, %rcx
1:
    movq %rcx, %cr3
.if ISOLATE
    testq %rcx, %rcx
    js ctx_skip_pt_switch            // both PCIDs of the space are kept
    call x86_64_drop_user_pcid
.endif
ctx_skip_pt_switch:
    // Release old only once this CPU is off its root: another CPU may then run it, end it and free that root.
    testq %rdi, %rdi
    jz 2f
    movb $0, TASK_CTX_SAVING_OFFSET(%rdi)
2:
.if CET_IBT
    // `jmp *%rax` would #CP: the landing site has no ENDBR64. `ret` is not tracked.
    // The word at RSP-8 already holds this address, or is a new task's first unused stack word. No red zone.
    // The mispredict is the outgoing caller. Retbleed is every kernel `ret` (X86_MIT_RETBLEED). This adds no new class.
    pushq %rax
    ret
.elseif MIT_THUNK
    // The one indirect jump the compiler did not emit.
    movq %rax, %r11
    jmp __x86_indirect_thunk_r11
.else
    jmp *%rax
.endif

.size context_switch, . - context_switch
