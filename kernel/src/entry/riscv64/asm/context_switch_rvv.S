# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# `tp` is the hart id. This file never saves it: under rvv nothing writes it after boot.
# s0 keeps the new task across `rvv_ctx_switch`, s1 the old (0: none), which moves to t6 for the release at the end.

.option arch, +m, +a, +c, +zicsr, +zifencei, +zaamo, +zalrsc, +zmmul

.equ CTX_RA, {ctx_ra}
.equ CTX_SP, {ctx_sp}
.equ CTX_S0, {ctx_s0}
.equ CTX_S1, {ctx_s1}
.equ CTX_S2, {ctx_s2}
.equ CTX_S3, {ctx_s3}
.equ CTX_S4, {ctx_s4}
.equ CTX_S5, {ctx_s5}
.equ CTX_S6, {ctx_s6}
.equ CTX_S7, {ctx_s7}
.equ CTX_S8, {ctx_s8}
.equ CTX_S9, {ctx_s9}
.equ CTX_S10, {ctx_s10}
.equ CTX_S11, {ctx_s11}
.equ CTX_PC, {ctx_pc}

# Vector state is keyed by `Task.stack_idx`, tagged with `Task.tid`.
.equ TASK_SATP_OFFSET,       {task_satp_off}
# Past this a hart skips publishing its root and `tlb::shootdown` never signals it.
.equ TLB_MAX_HARTS,          {tlb_max_harts}
.equ TASK_CTX_SAVING_OFFSET, {context_saving_off}
# A saved pc may be `riscv64_ipc_resume_stub`.
.equ IPC_RESUME_POINTS,      {ipc_resume_points}
.equ SSTATUS_SUM_BIT,        {sstatus_sum}
.equ SUM_SWITCH_CANARY,      {sum_switch_canary}
.equ TASK_TID_OFFSET,        {task_tid_off}
.equ TASK_SLOT_OFFSET,       {task_slot_off}

.section .text
.align 4
.global context_switch

context_switch:
    beqz a0, rvv_restore_only

save_old_task:
    # s0 is stored before it becomes scratch.
    sd ra,  CTX_RA(a0)
    sd sp,  CTX_SP(a0)
    sd s0,  CTX_S0(a0)
    sd s1,  CTX_S1(a0)
    sd s2,  CTX_S2(a0)
    sd s3,  CTX_S3(a0)
    sd s4,  CTX_S4(a0)
    sd s5,  CTX_S5(a0)
    sd s6,  CTX_S6(a0)
    sd s7,  CTX_S7(a0)
    sd s8,  CTX_S8(a0)
    sd s9,  CTX_S9(a0)
    sd s10, CTX_S10(a0)
    sd s11, CTX_S11(a0)
    sd ra,  CTX_PC(a0)

    # `rvv_ctx_switch` clobbers a0/a1. The release store still needs the old task.
    mv  s0, a1
    mv  s1, a0
    ld  a0, TASK_SLOT_OFFSET(s1)
    lw  a1, TASK_TID_OFFSET(s1)
    ld  a2, TASK_SLOT_OFFSET(s0)
    lw  a3, TASK_TID_OFFSET(s0)
    call rvv_ctx_switch
    mv  a1, s0
    j   restore_new_task

rvv_restore_only:
    # `old` is null. Slot -1 is past the vector table, so only the new state is loaded.
    mv  s0, a1
    li  s1, 0
    li  a0, -1
    li  a1, 0
    ld  a2, TASK_SLOT_OFFSET(s0)
    lw  a3, TASK_TID_OFFSET(s0)
    call rvv_ctx_switch
    mv  a1, s0

restore_new_task:
    mv   t6, s1
    # A UserAccess window never outlives its task: the next one starts with user memory closed.
.if SUM_SWITCH_CANARY == 0
    li   t3, SSTATUS_SUM_BIT
    csrc sstatus, t3
.endif
    ld sp,  CTX_SP(a1)
    # A pc of `riscv64_ipc_resume_stub` reloads ra and s0-s11 from the trap frame. Skip those loads.
    ld t0,  CTX_PC(a1)
.if IPC_RESUME_POINTS
    la   t3, riscv64_ipc_resume_stub
    beq  t0, t3, ctx_callee_saved_skipped
.endif
    ld ra,  CTX_RA(a1)
    ld s0,  CTX_S0(a1)
    ld s1,  CTX_S1(a1)
    ld s2,  CTX_S2(a1)
    ld s3,  CTX_S3(a1)
    ld s4,  CTX_S4(a1)
    ld s5,  CTX_S5(a1)
    ld s6,  CTX_S6(a1)
    ld s7,  CTX_S7(a1)
    ld s8,  CTX_S8(a1)
    ld s9,  CTX_S9(a1)
    ld s10, CTX_S10(a1)
    ld s11, CTX_S11(a1)
ctx_callee_saved_skipped:

    ld t1,  TASK_SATP_OFFSET(a1)
    csrr t2, satp
    # `AZOS_TLB_SWITCH_FLUSH[hart]`: 0 keep, 1 flush when the root changes, 2 flush even when it does not.
    li   t5, 1
    li   t3, TLB_MAX_HARTS
    bgeu tp, t3, 2f
    la   t3, AZOS_TLB_SWITCH_FLUSH
    slli t4, tp, 3
    add  t3, t3, t4
    ld   t5, 0(t3)
2:
    bne t1, t2, rvv_do_pt_switch
    li   t3, 2
    bne  t5, t3, rvv_skip_pt_switch
    sfence.vma zero, zero
    j    rvv_skip_pt_switch
rvv_do_pt_switch:
    # `tp` is still this hart's id. The publish is what `tlb::shootdown` waits on.
    li   t3, TLB_MAX_HARTS
    bgeu tp, t3, 1f
    la   t3, AZOS_HART_SATP
    slli t4, tp, 3
    add  t3, t3, t4
    sd   t1, 0(t3)
    fence rw, rw
1:
    csrw satp, t1
    beqz t5, rvv_skip_pt_switch
    sfence.vma zero, zero

rvv_skip_pt_switch:
    # Release old only once this hart is off its root: another hart may then run it, end it and free that root.
    beqz t6, 3f
    # `io` too: old may resume elsewhere and free a mutex it wrote a device register under.
    fence iorw, w
    sb   zero, TASK_CTX_SAVING_OFFSET(t6)
3:
    jr t0

.size context_switch, . - context_switch
