// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//
// Callee-saved GPRs only. The kernel is soft-float, so d8-d15 are never live across a call.
// `TPIDR_EL1` is the hart id from `boot.S`. Never load it from `CTX_TP`: that word is which ready queue the task sits on.
// `task_satp == 0` is the kernel root (`AARCH64_KERNEL_TTBR0`). A literal 0 would walk the unmapped page at PA 0.

// TaskContext field offsets, from `offset_of!` in the `global_asm!` block.
.equ CTX_RA,   {ctx_ra}
.equ CTX_SP,   {ctx_sp}
.equ CTX_X19,  {ctx_x19}
.equ CTX_X21,  {ctx_x21}
.equ CTX_X23,  {ctx_x23}
.equ CTX_X25,  {ctx_x25}
.equ CTX_X27,  {ctx_x27}
.equ CTX_X29,  {ctx_x29}
.equ CTX_PC,   {ctx_pc}
.equ CTX_TP,   {ctx_tp}
// Length of `AZOS_TLB_SWITCH_FLUSH`.
.equ TLB_MAX_HARTS, {tlb_max_harts}

.equ TASK_SATP_OFFSET,       {task_satp_off}
.equ TASK_CTX_SAVING_OFFSET, {context_saving_off}

// Soft-float kernel; the lazy-FP block below names V registers on purpose.
.arch_extension fp
.arch_extension simd

.section .text
.align 4
.global context_switch

context_switch:
    hint #38                     // bti jc: CFI landing pad (Kconfig A64_BTI), a no-op without FEAT_BTI
    // Live user FP, if any, is saved before the context_saving release: that store lets another hart reuse the slot.
    mrs  x10, TPIDR_EL1
    adrp x11, AARCH64_FP_LIVE
    add  x11, x11, :lo12:AARCH64_FP_LIVE
    add  x11, x11, x10, lsl #3
    ldr  x12, [x11]
    cbz  x12, .Lfp_not_live
    cbz  x0, .Lfp_drop
    stp  q0,  q1,  [x12, #0  * 16]
    stp  q2,  q3,  [x12, #2  * 16]
    stp  q4,  q5,  [x12, #4  * 16]
    stp  q6,  q7,  [x12, #6  * 16]
    stp  q8,  q9,  [x12, #8  * 16]
    stp  q10, q11, [x12, #10 * 16]
    stp  q12, q13, [x12, #12 * 16]
    stp  q14, q15, [x12, #14 * 16]
    stp  q16, q17, [x12, #16 * 16]
    stp  q18, q19, [x12, #18 * 16]
    stp  q20, q21, [x12, #20 * 16]
    stp  q22, q23, [x12, #22 * 16]
    stp  q24, q25, [x12, #24 * 16]
    stp  q26, q27, [x12, #26 * 16]
    stp  q28, q29, [x12, #28 * 16]
    stp  q30, q31, [x12, #30 * 16]
    mrs  x13, FPSR
    mrs  x14, FPCR
    str  w13, [x12, #512]
    str  w14, [x12, #516]
.Lfp_drop:
    // EL0 traps only on the next FP instruction. Zero the regs so a speculative read cannot see the outgoing state.
    movi v0.2d, #0
    movi v1.2d, #0
    movi v2.2d, #0
    movi v3.2d, #0
    movi v4.2d, #0
    movi v5.2d, #0
    movi v6.2d, #0
    movi v7.2d, #0
    movi v8.2d, #0
    movi v9.2d, #0
    movi v10.2d, #0
    movi v11.2d, #0
    movi v12.2d, #0
    movi v13.2d, #0
    movi v14.2d, #0
    movi v15.2d, #0
    movi v16.2d, #0
    movi v17.2d, #0
    movi v18.2d, #0
    movi v19.2d, #0
    movi v20.2d, #0
    movi v21.2d, #0
    movi v22.2d, #0
    movi v23.2d, #0
    movi v24.2d, #0
    movi v25.2d, #0
    movi v26.2d, #0
    movi v27.2d, #0
    movi v28.2d, #0
    movi v29.2d, #0
    movi v30.2d, #0
    movi v31.2d, #0
    msr  FPSR, xzr
    msr  FPCR, xzr
    str  xzr, [x11]
    mov  x13, #0x100000        // CPACR_EL1.FPEN = 0b01 (bits [21:20])
    msr  CPACR_EL1, x13
.Lfp_not_live:

    // old == NULL: first switch, or a zombie whose slot may already be reused. Nothing is written to its area.
    cbz x0, restore_new_task

save_old_task:
    stp x19, x20, [x0, #CTX_X19]
    stp x21, x22, [x0, #CTX_X21]
    stp x23, x24, [x0, #CTX_X23]
    stp x25, x26, [x0, #CTX_X25]
    stp x27, x28, [x0, #CTX_X27]
    str x29,      [x0, #CTX_X29]
    str x30,      [x0, #CTX_RA]

    mov x9, sp
    str x9,  [x0, #CTX_SP]

    // Resume PC is LR. A fresh task's pc and ra are both its entry, so one restore path covers both.
    str x30,      [x0, #CTX_PC]

    // `CTX_TP` is not hart identity. Leave `TPIDR_EL1` as `boot.S` published it.

    // Last touch of old, and inline: a call would run on old's stack after another core was told it is free.
    dmb ish
    mov x9, #0
    strb w9, [x0, #TASK_CTX_SAVING_OFFSET]

restore_new_task:
    ldp x19, x20, [x1, #CTX_X19]
    ldp x21, x22, [x1, #CTX_X21]
    ldp x23, x24, [x1, #CTX_X23]
    ldp x25, x26, [x1, #CTX_X25]
    ldp x27, x28, [x1, #CTX_X27]
    ldr x29,      [x1, #CTX_X29]
    ldr x30,      [x1, #CTX_RA]

    ldr x9, [x1, #CTX_SP]
    mov sp, x9

    // Do not write `TPIDR_EL1` from `CTX_TP`.

    // x9 survives the page-table switch below.
    ldr x9, [x1, #CTX_PC]

    // 0 is not a TTBR. Resolve it to the kernel root. Writing 0 would walk PA 0, which is unmapped.
    ldr x10, [x1, #TASK_SATP_OFFSET]
    cbnz x10, ctx_have_satp
    adrp x10, AARCH64_KERNEL_TTBR0
    add  x10, x10, :lo12:AARCH64_KERNEL_TTBR0
    ldr  x10, [x10]
    // Still 0 (not published yet): keep whatever is loaded. Never install a literal 0.
    cbz x10, ctx_skip_pt_switch
ctx_have_satp:
    // 0 keep (nG leaves carry the ASID), 1 flush when the root changes, 2 flush even when it does not.
    mrs  x12, TPIDR_EL1
    mov  x14, #1
    cmp  x12, #TLB_MAX_HARTS
    b.hs 2f
    adrp x13, AZOS_TLB_SWITCH_FLUSH
    add  x13, x13, :lo12:AZOS_TLB_SWITCH_FLUSH
    ldr  x14, [x13, x12, lsl #3]
2:
    mrs x11, TTBR0_EL1
    cmp x10, x11
    b.ne 3f
    cmp  x14, #2
    b.ne ctx_skip_pt_switch
    b    4f
3:
    // Publish, fenced, before the write: a freer either sees this root or this PE's walks see the freer's stores.
    cmp  x12, #TLB_MAX_HARTS
    b.hs .Lctx_published
    adrp x15, AZOS_HART_TTBR0
    add  x15, x15, :lo12:AZOS_HART_TTBR0
    and  x16, x10, #0x0000fffffffffffe
    str  x16, [x15, x12, lsl #3]
    dmb  ish
.Lctx_published:
    msr TTBR0_EL1, x10
    isb
    cbz  x14, ctx_skip_pt_switch
4:
    tlbi vmalle1
    dsb ish                 // invalidation complete before any walk of the new table
    isb

ctx_skip_pt_switch:
    // The caller's next instruction has no landing pad. `ret` is not BTI-checked; `br` would be.
    ret x9              // jump to new task's PC

.extern AARCH64_KERNEL_TTBR0
.extern AARCH64_FP_LIVE

.size context_switch, . - context_switch
