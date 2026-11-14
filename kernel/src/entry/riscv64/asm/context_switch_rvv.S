# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#
# Context Switch with RVV 1.0 vector register save/restore (Phase 12)
#
# Same interface as context_switch.S but additionally saves/restores v0-v31,
# vl, vtype, and vstart via rvv_ctx_save() / rvv_ctx_restore() (defined in
# arch/riscv/src/fp.rs).  Only linked when --features rvv is active.
#
# fn context_switch(old: *mut Task, new: *mut Task)
#   a0 = old task pointer (NULL on first call)
#   a1 = new task pointer
#
# Task::context (TaskContext) is at offset 0 of Task.
#
# ── `tp` under rvv: deliberately absent, and now harmless ────────────
#
# This file has no CTX_TP offset and never touches `tp`, unlike
# context_switch.S, which saves and restores it to keep `current_cpu_id()`
# consistent with the hart a task was migrated to (K-A11). That asymmetry is
# NOT an oversight to be "fixed" by copying the K-A11 code here — read this
# before you do:
#
#   * `tp` is the hart id. Under rvv nothing ever changes it after boot.S sets
#     it, so it is a per-hart invariant by construction: a hart's `tp` is
#     always its own id, whatever task happens to be running. `current_cpu_id()`
#     is therefore correct here for the same reason it is correct in
#     context_switch.S, by a different route.
#   * K-A11's `task.context.tp = target_cpu` bookkeeping
#     (crates/core/sched/src/scheduler/) is placement only, here as in every
#     build since K1 M2: the wake and balance paths read it as the task's home.
#   * Before K-C16 this was NOT harmless. trap_entry.S restored `tp` from the
#     trap frame on the way back from U-mode, so a ring-3 task that wrote `tp`
#     poisoned the kernel's idea of which hart it was on — and under rvv there
#     was nothing anywhere that would ever correct it again. K-C16 re-establishes
#     the kernel `tp` from the per-hart trap vector on every entry from U, which
#     closes that for this build too.
#
# So: leave `tp` out of this file. If you ever add it, the K-A11 invariant must
# hold on both paths.
#
# (This paragraph used to end by naming an rvv exemption in do_schedule(),
# which existed because this file never cleared `context_saving`. It does now
# — see the K-C23 release store in the save tail below — and the exemption is
# gone with it: `--features rvv` no longer takes a different scheduler path.)
#
# Vector save strategy:
#   s0 is used as scratch to preserve a1 (new task ptr) across `call`,
#   s1 to preserve a0 (old task ptr) for the K-C23 store.
#   s0 is saved to old->context BEFORE we overwrite it, so the old task's s0
#   value is preserved.  When control returns to that task, ld s0, CTX_S0(a1)
#   restores it from the new task's saved context.

.option arch, +m, +a, +c, +zicsr, +zifencei, +zaamo, +zalrsc, +zmmul

# TaskContext field offsets, injected via offset_of! (kernel/src/entry/riscv64/asm.rs).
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

# Task struct offsets — auto-generated via offset_of! in main.rs. The first
# two are the SAME constants context_switch.S takes, from the same injection
# site: this file used to take only the first, because it never cleared
# context_saving.
#
# TASK_TID_OFFSET is this file's own addition: rvv_ctx_save/rvv_ctx_restore
# used to be handed the raw task pointer and read a TID out of it at a
# hand-picked byte offset (120) — which was actually TaskContext.tp (the
# hart id), not Task.tid (offset 128). Both are now loaded here, from the
# real offset_of!(Task, tid), and passed as the tid argument (a0) instead.
.equ TASK_SATP_OFFSET,       {task_satp_off}
# Length of `AZOS_HART_SATP` (`azos_arch::tlb::TLB_MAX_HARTS`, Kconfig
# `NR_CPUS`), injected by the `global_asm!` block in kernel/src/main.rs. It
# was a literal 8 here: past it a hart skipped publishing its root and
# `tlb::shootdown` never signalled it.
.equ TLB_MAX_HARTS,          {tlb_max_harts}
.equ TASK_CTX_SAVING_OFFSET, {context_saving_off}
# azos_syscall::fastpath::RESUME: a saved context may start at
# `riscv64_ipc_resume_stub` (see restore_new_task).
.equ IPC_RESUME_POINTS,      {ipc_resume_points}
.equ TASK_TID_OFFSET,        {task_tid_off}

.section .text
.align 4
.global context_switch

context_switch:
    beqz a0, rvv_restore_only

save_old_task:
    # Save callee-saved registers to old->context (offset 0).
    # s0 is saved first so we can reuse it as scratch below.
    sd ra,  CTX_RA(a0)
    sd sp,  CTX_SP(a0)
    sd s0,  CTX_S0(a0)    # saved before we use s0 as scratch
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
    sd ra,  CTX_PC(a0)    # context.pc = return address

    # Save vector state for old task.
    # Preserve a1 (new task ptr) across the call in s0 (callee-saved), and
    # the OLD task ptr in s1 — `rvv_ctx_save`/`rvv_ctx_restore` clobber a0,
    # and the K-C23 release store below still needs it. Both s0 and s1 were
    # already written to old->context above, so using them as scratch loses
    # nothing: this hart reloads both from the NEW task's context in
    # `restore_new_task`.
    mv  s0, a1
    mv  s1, a0
    lw  a0, TASK_TID_OFFSET(a0)  # a0 = old task's tid (was: old task ptr)
    call rvv_ctx_save            # rvv_ctx_save(a0 = old tid)

    # Restore vector state for new task.
    mv  a0, s0                   # a0 = new task ptr
    lw  a0, TASK_TID_OFFSET(a0)  # a0 = new task's tid
    call rvv_ctx_restore         # rvv_ctx_restore(a0 = new tid)
    mv  a1, s0                   # restore a1 for restore_new_task

    # K-C23, and it is why this file no longer needs a scheduler exemption.
    # Publish "old's registers are saved, old's stack is up for grabs" as a
    # release store, exactly as context_switch.S does: `fence rw, w` orders
    # every save above — including the vector state written inside
    # `rvv_ctx_save` — ahead of it, and `sb` because AtomicBool is one byte.
    #
    # **Position is the whole argument.** It must come AFTER the last `call`,
    # because `sp` still points at OLD's stack until `restore_new_task` loads
    # `sp` from a1 — a call placed after this store would push a frame onto a
    # stack another hart has already been told it may reuse. It must come
    # BEFORE that `sp` load only in the sense that nothing in between touches
    # old: the remaining instructions are loads from a1. Same window
    # context_switch.S uses, for the same reason.
    #
    # Until this landed, this file never cleared the flag, and `do_schedule`
    # compiled the K-C24 double-dispatch protection out entirely under
    # `--features rvv` — in a build the gate runs at `-smp 4`.
    fence rw, w
    sb   zero, TASK_CTX_SAVING_OFFSET(s1)
    j   restore_new_task

rvv_restore_only:
    # First context switch: old == NULL, skip saving.
    # Restore vector state for new task only.
    mv  s0, a1
    mv  a0, a1
    lw  a0, TASK_TID_OFFSET(a0)  # a0 = new task's tid (was: new task ptr)
    call rvv_ctx_restore
    mv  a1, s0

restore_new_task:
    ld sp,  CTX_SP(a1)
    # Chain E commit 9 (Kconfig IPC_FASTPATH_RESUME): a context the IPC fast
    # path pointed at its resume stub starts there with only sp, a1 (new)
    # and tp; the stub's exits (`trap_native_return`, `trap_return`) reload
    # ra and s0-s11 from the trap frame, and the stub's own `call` writes ra.
    # So skip the thirteen loads of what that context last saved (the
    # frames it blocked in are abandoned); the save side above is unchanged.
    # Every other switch pays the `la` and the branch.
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

    # (t0 = CTX_PC: loaded above)

    # Switch page table only if SATP actually changes.
    ld t1,  TASK_SATP_OFFSET(a1)
    csrr t2, satp
    # N12 (Kconfig TLB_RETAIN): `AZOS_TLB_SWITCH_FLUSH[hart]`, set by
    # `azos_sched::asid::prepare_switch` on this hart just before this call:
    # 0 = keep the TLB (ASID-tagged, same generation), 1 = flush when the
    # root changes (TLB_RETAIN off, or no ASID bits: the old behaviour),
    # 2 = flush even when it does not (a rollover or a skipped shootdown).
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
    # TLB shootdown bookkeeping — see context_switch.S. This file never
    # loads tp (header note), so tp is this hart's id throughout.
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
    jr t0

.size context_switch, . - context_switch
