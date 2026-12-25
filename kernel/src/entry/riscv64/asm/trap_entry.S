# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#
# Trap Entry Point (Assembly)
# RISC-V trap handler entry point
#
# Entered when any trap (exception or interrupt) occurs.
# Saves all registers, calls Rust trap_handler, restores state. One exception
# (Chain E commit 8, Kconfig SYSCALL_LEAN_ENTRY): a native task's `ecall`
# saves and restores only what the native syscall contract preserves, see
# `trap_from_user` below.
#
# Stack Switching for U-mode traps:
#   sscratch holds kernel SP when in U-mode (0 when in S-mode).
#   On trap: swap SP <-> sscratch to get kernel stack.
#
# the kernel `tp` (= logical CPU id) is re-established from the per-hart trap
# vector on every trap taken from U-mode.  See the block comment above
# `trap_hart_vectors` for the full rationale.

.option arch, +m, +a, +c, +zicsr, +zifencei, +zaamo, +zalrsc, +zmmul

# TrapFrame layout constants (B2-01).
# NOT hand-duplicated: these six were `.equ N` literals with a comment
# claiming they matched "arch/facade/src/trap.rs" — that path is an 18-line
# facade, not the struct, and nothing checked the numbers against either.
# `{trap_frame_size}` / `{tf_sepc}` / `{tf_sstatus}` / `{tf_scause}` /
# `{tf_stval}` / `{tf_sp}` are substituted by the `global_asm!(...)` block in
# kernel/src/main.rs via `size_of::<TrapFrame>()` / `offset_of!(TrapFrame,
# ..)` on the real struct in arch/riscv/src/trap.rs — the same
# technique this file already uses for `{max_harts}` / `{irq_stack_size}`
# below and context_switch.S uses for `task_satp_off`. A field added before
# `sepc` moves these automatically instead of silently disagreeing with a
# hand-copied number.
.equ TRAP_FRAME_SIZE, {trap_frame_size}   # size_of::<TrapFrame>()
.equ TF_SEPC,         {tf_sepc}           # offset of sepc    in TrapFrame
.equ TF_SSTATUS,      {tf_sstatus}        # offset of sstatus in TrapFrame
.equ TF_SCAUSE,       {tf_scause}         # offset of scause  in TrapFrame
.equ TF_STVAL,        {tf_stval}          # offset of stval   in TrapFrame
.equ TF_SP,           {tf_sp}             # offset of regs[2] (saved SP)

# Chain E commit 8 (Kconfig SYSCALL_LEAN_ENTRY): the native syscall path.
# TF_TAG is the frame's regs[0] slot (x0 is never saved), written once at a
# task's first entry to U-mode (`sret_to_user`/`sret_to_user_forked`,
# crates/core/sched/src/process.rs) and by no trap: FRAME_TAG_NATIVE (=
# the `ecall`-from-U cause) for a native task, 0 for a Linux one. A U-mode
# trap whose scause equals its frame's tag is a native task's syscall.
// The kernel stack window (crates/core/mm/src/kstack.rs): a frame whose base
// has KSTACK_BIT set, in the window (sp >> KSTACK_WSHIFT == KSTACK_WTAG), has
// run off a task stack's bottom into the guard below it.
.equ KSTACK_BIT,      {kstack_bit}
.equ KSTACK_WSHIFT,   {kstack_wshift}
.equ KSTACK_WTAG,     {kstack_wtag}

// S-mode trap, before the frame is stored: sp is the interrupted kernel SP
// and sscratch is 0 (put back here). A frame that would land in a task
// stack's guard goes to `kstack_overflow` instead, which never returns.
.macro KSTACK_CHECK
    csrw    sscratch, t0
    addi    t0, sp, -TRAP_FRAME_SIZE
    srli    t0, t0, KSTACK_BIT
    andi    t0, t0, 1
    beqz    t0, 1f
    addi    t0, sp, -TRAP_FRAME_SIZE
    srli    t0, t0, KSTACK_WSHIFT
    addi    t0, t0, -KSTACK_WTAG
    beqz    t0, kstack_overflow
1:  csrrw   t0, sscratch, zero
.endm

.equ SYSCALL_LEAN,     {syscall_lean}
.equ TF_TAG,           {tf_tag}
.equ UDF_LEAN_CANARY,  {udf_lean_canary}
# Canary `syscall-abi-canary`: the native exit flips bit 0 of s3 when the
# call's a1 was SYSCALL_ABI_CANARY_A1 (abitest's callee-saved check sets it).
# Chain E cut 7 (Kconfig IPC_FASTPATH): the native path's branch for the two
# calls the IPC fast path takes, SYS_IPC_REPLY_ACCEPT (IPC_FAST_LO) and
# SYS_IPC_CALL (IPC_FAST_LO + 4, asserted where these are bound).
.equ IPC_FAST_ENTRY,   {ipc_fast_entry}
.equ IPC_FAST_LO,      {ipc_fast_lo}

.equ SYSCALL_ABI_CANARY, {syscall_abi_canary}
# What a handler runs without, by where the trap came from.
.equ SSTATUS_OFF_KERNEL, {sstatus_off_kernel}
.equ SSTATUS_OFF_USER,   {sstatus_off_user}
.equ SSTATUS_FS,         {sstatus_fs}
.equ SYSCALL_ABI_CANARY_A1, {syscall_abi_canary_a1}
.equ TASK_REAP_OFFSET, {task_reap_off}  # Task::reap_on_resume (Chain E commit 9)
.equ RESUME_EXIT_CALL, {resume_exit_call}  # azos_sched::scheduler::IPC_FAST_EXIT_CALL

# sstatus bit constants
.equ SSTATUS_SPP, (1 << 8)        # Supervisor Previous Privilege

# Number of harts with a dedicated trap-vector slot.
# NOT hand-duplicated: `{max_harts}` is substituted by the
# `global_asm!(..., max_harts = const MAX_HARTS)` block in
# kernel/src/main.rs — same technique as context_switch.S's `task_satp_off`.
# kernel/src/main.rs::MAX_HARTS is the single source; do not replace this
# with a literal.
.equ MAX_HARTS, {max_harts}

# Size of one hart's interrupt stack, from CONFIG_INTERRUPT_STACK_SIZE_KB
# through the same global_asm! substitution.  The stacks themselves are in
# the per-CPU areas, reached through `AZOS_IRQ_STACK_BASE` (kernel/src/main.rs);
# one hand-written size here and another there is the class of constant that
# drifts silently, and the symptom would be a hart running off the end of its
# stack into whatever lies below it.
.equ IRQ_STACK_SIZE, {irq_stack_size}

.section .text

# ── K-C16: per-hart trap vectors ────────────────────────────────────────────
#
# THE BUG.  In this kernel `tp` carries the logical CPU id (dense, the boot
# hart is 0; not the hardware `mhartid`, which `azos_percpu::hw_id` maps back
# at the SBI/PLIC boundary): `boot.S` sets it and
# `sched::smp::current_cpu_id()` is literally `mv rd, tp`, so
# every `PER_CPU[current_cpu_id()]` access depends on it.  The trap entry used
# to save the incoming `tp` into the frame and never re-establish a kernel
# value, which means that after ANY trap from U-mode the kernel ran on the
# `tp` ring 3 handed it.  A user task that writes `tp` and issues an `ecall`
# makes the kernel believe it is on another hart: wrong ready queue, wrong
# "current task", wrong scheduler state — a privilege-boundary hole reachable
# from ring 3 with no privileges at all.  It only failed to explode because no
# program in this tree happens to touch `tp` (there is no TLS here).  That is
# a convention, not a defence.
#
# WHERE THE CPU ID COMES FROM.  RISC-V gives S-mode no `mhartid`, and this
# kernel already spends `sscratch` on the kernel SP (`csrrw sp, sscratch, sp`
# at the top of the entry), so the usual "sscratch points at a per-hart
# struct" trick is not available without rewriting every writer of sscratch —
# including two `csrw sscratch, sp` sites in Rust (crates/core/sched/src/process.rs
# sret_to_user / sret_to_user_forked) that belong to another lane.  Worse, any
# sscratch-based tag has a bootstrap hole: the FIRST trap after `sret_to_user`
# would see an untagged value.
#
# `stvec` has none of those problems.  It is a per-hart CSR, it is set to the
# hart's slot once at boot, over boot.S's early vector (boot.S for secondaries,
# `trap_init()` in kernel/src/entry/riscv64/irq.rs for the boot hart), it is
# not writable from U-mode, and it is already correct at the very first trap a
# task ever takes.  So each hart gets its OWN vector slot and the entry recovers
# the id from `stvec`.
#
# LAYOUT.  One 8-byte slot per hart:
#
#     slot k:  [ .word k ][ j trap_entry_common ]     <- stvec points HERE (+4)
#              ^ base+8k                ^ base+8k+4
#
# The id word sits BELOW the entry point on purpose: `.balign 8` alone then
# pins its offset at -4 from `stvec`, whatever the assembler does with the
# `j` (a compressed `c.j` would shift a trailing word to +2 and we would read
# the next slot's opcode as a hart id).  `stvec` ends up 4-byte aligned, which
# is what Direct mode and `trap_init()`'s `trap_addr & 0x3 == 0` assert want.
#
# THE BOOT HART.  Whatever its hardware id, it is logical CPU 0, so
# `trap_init()` installs slot 0 and the id word says 0 like for any other CPU;
# nothing is patched at run time (`enforce_wx()` maps .text RX later on and a
# store there would fault).
#
# COST: 2 instructions per U-mode trap (csrr, lw).  Zero on S-mode traps, zero
# on the context-switch path.  The load hits .text/.data, both mapped R in the
# kernel PT and shared into every user PT by copy_kernel_entries_to_user(), so
# it is safe to execute before satp is switched back.  Against the ~1879 ns
# syscall floor this is noise.
.balign 8
.global trap_hart_vectors
trap_hart_vectors:
.set hart_slot_id, 0
.rept MAX_HARTS
    .balign 8
    .word hart_slot_id                 # this slot's hart id, at stvec-4
    j     trap_entry_common
    .set  hart_slot_id, hart_slot_id + 1
.endr

# A kernel stack overflow: the interrupted SP is in a task stack's guard.
# Fatal, so every register is scratch: the report runs on this hart's own
# overflow stack (tp is the hart id in the kernel).
kstack_overflow:
    mv      a1, sp
    csrr    a0, sepc
    csrr    a2, stval
    li      t0, MAX_HARTS
    bgeu    tp, t0, 2f
    la      t0, AZOS_KSTACK_OVF_TOP
    slli    t1, tp, 3
    add     t0, t0, t1
    ld      t0, 0(t0)
    beqz    t0, 2f
    mv      sp, t0
    call    azos_kstack_overflow
2:  wfi
    j       2b

.align 4
.global trap_return

#
# trap_entry_common - Entry point for all traps (shared body)
#
# CPU sets sepc, scause, stval, then jumps to this hart's stvec slot, which
# jumps here.
#
trap_entry_common:
    # Swap SP <-> sscratch
    csrrw sp, sscratch, sp

.if SYSCALL_LEAN
    # SP != 0: we came from U-mode, SP = kernel stack, sscratch = user SP.
    # Out of line (`trap_from_user`, after `restore_to_smode`): it tells a
    # native task's syscall, which takes the lean path, from every other
    # trap from U-mode, which comes back to `trap_save_rest` below.
    bnez sp, trap_from_user

    # SP == 0: we came from S-mode (sscratch was 0). Swap back, then the
    # full save, exactly as with SYSCALL_LEAN_ENTRY off.
    csrrw sp, sscratch, sp
    KSTACK_CHECK
    addi sp, sp, -TRAP_FRAME_SIZE
    sd x10, 80(sp)    # a0
    sd x11, 88(sp)    # a1

    # Every general-purpose register but a0/a1, which both ways in have
    # already stored (the U-mode way used them to classify the trap).
trap_save_rest:
.else
    # SP != 0: we came from U-mode, SP = kernel stack, sscratch = user SP.
    # (One taken branch instead of a not-taken `beqz` plus a `j` on
    # every trap from U-mode, every syscall included.)
    bnez sp, trap_save_context

    # SP == 0: we came from S-mode (sscratch was 0)
trap_from_smode:
    # Restore: swap back (get real kernel SP from sscratch)
    csrrw sp, sscratch, sp
    # Now SP = kernel stack, sscratch = 0 again
    KSTACK_CHECK

trap_save_context:
    # Allocate trap frame
    addi sp, sp, -TRAP_FRAME_SIZE
    sd x10, 80(sp)    # a0
    sd x11, 88(sp)    # a1
.endif

    # Save general-purpose registers x0-x31
    # x0 is always 0, skip but reserve space (offset 0). Since Chain E
    # commit 8 that slot is the frame's tag (TF_TAG, `trap_from_user`), and
    # no trap ever writes it.
    sd x1,   8(sp)    # ra
    # x2 (sp) saved below
    sd x3,  24(sp)    # gp
    sd x4,  32(sp)    # tp
    sd x5,  40(sp)    # t0
    sd x6,  48(sp)    # t1
    sd x7,  56(sp)    # t2
    sd x8,  64(sp)    # s0/fp
    sd x9,  72(sp)    # s1
    # x10/x11 (a0/a1) stored above
    sd x12, 96(sp)    # a2
    sd x13, 104(sp)   # a3
    sd x14, 112(sp)   # a4
    sd x15, 120(sp)   # a5
    sd x16, 128(sp)   # a6
    sd x17, 136(sp)   # a7 (syscall number)
    sd x18, 144(sp)   # s2
    sd x19, 152(sp)   # s3
    sd x20, 160(sp)   # s4
    sd x21, 168(sp)   # s5
    sd x22, 176(sp)   # s6
    sd x23, 184(sp)   # s7
    sd x24, 192(sp)   # s8
    sd x25, 200(sp)   # s9
    sd x26, 208(sp)   # s10
    sd x27, 216(sp)   # s11
    sd x28, 224(sp)   # t3
    sd x29, 232(sp)   # t4
    sd x30, 240(sp)   # t5
    sd x31, 248(sp)   # t6

    # Save original SP: check SPP bit to determine origin
    # sstatus read once: t5 is already in the frame, so it holds
    # the value `save_csrs` stores, and nothing on either path below writes
    # sstatus or t5.
    csrr t5, sstatus
    andi t0, t5, SSTATUS_SPP
    bnez t0, save_smode_sp

    # Came from U-mode: original SP is in sscratch
    csrr t0, sscratch
    sd t0, TF_SP(sp)            # regs[2] = user SP
    csrw sscratch, zero         # Mark: now in S-mode

    # re-establish the kernel tp (= hart id) for the hart we are
    # ACTUALLY on, instead of trusting the tp ring 3 handed us.  The user's
    # own tp is already safe in the frame at 32(sp) and is given back
    # untouched on the way out — user code may keep whatever tp it likes, it
    # just may not impose it on the kernel.
    # x5/t0 is already saved in the frame at this point, so it is free.
    csrr t0, stvec              # per-hart CSR; U-mode cannot write it
    lw   tp, -4(t0)             # id word sits 4 bytes below every vector slot
    li   t4, SSTATUS_OFF_USER
    j save_csrs

save_smode_sp:
    # Came from S-mode: original SP = current SP + frame size
    addi t0, sp, TRAP_FRAME_SIZE
    sd t0, TF_SP(sp)            # regs[2] = kernel SP before frame
    # FS stays: the interrupted task may be inside `VectorFpAccess`.
    li t4, SSTATUS_OFF_KERNEL

save_csrs:
    csrr t0, sepc
    sd t0, TF_SEPC(sp)

    sd t5, TF_SSTATUS(sp)

    # The frame keeps the SUM, FS and VS the trap interrupted (the return
    # restores them); the handler, and any task it switches to, runs with user
    # memory closed and FS off. VS stays: on, it says ring 3's vector state is
    # in the registers, and the switch reads it to save them.
    csrc sstatus, t4

    csrr t0, stval
    sd t0, TF_STVAL(sp)

    # scause last: `t0` still holds it at the interrupt test below, which
    # used to read the CSR a second time.
    csrr t0, scause
    sd t0, TF_SCAUSE(sp)

    # Call Rust trap handler: a0 = pointer to TrapFrame
    # Returns SATP value in a0 (0 = no PT switch)
    #
    # B2-04: `riscv64_trap_handler` (kernel/src/entry/riscv64/mod.rs) is the
    # entry point (it replaced the old `trap_handler` in `main.rs`) — it
    # does the identical scause-bit dispatch through `TrapContext`, then
    # forwards to `irq::handle_interrupt`/`trap::handle_exception`.
    #
    # ── Interrupts run on this hart's own stack ──────────────────────────
    #
    # WHY.  An interrupt is taken on whatever stack was running, so the cost
    # of the handler lands on top of the deepest syscall chain in the tree.
    # That is exactly how every companion-peer boot died: a timer
    # taken during the receive path put its frame past the end of a 16 KiB
    # task stack.  Raising the task stack paid for that once; a dedicated
    # stack per hart stops the task stack having to budget for it at all.
    #
    # WHAT MOVES AND WHAT DOES NOT.  Only the HANDLER moves.  The trap frame
    # stays on the interrupted stack, because `trap_return` computes the next
    # trap's `sscratch` as frame + TRAP_FRAME_SIZE and hands it to U-mode.
    #
    # THE NESTING CHECK.  `sp - base < IRQ_STACK_SIZE` (unsigned, so a pointer
    # below the base wraps and fails the test) says this hart is already on
    # its interrupt stack -- a trap taken inside a handler.  Resetting sp to
    # the top there would drop the outer handler's frame and return into it.
    #
    # `tp` is the hart id and is valid on both paths that reach here: the
    # U-mode path re-established it from stvec at `save_csrs`, and the S-mode
    # path never left the kernel's own.
    #
    # t0-t4 are free: every general-purpose register is already in the frame.
    mv a0, sp

    bgez t0, trap_call_here          # bit 63 clear => exception, stay put

    # This CPU's interrupt stack, from its per-CPU area: one word per CPU
    # in AZOS_IRQ_STACK_BASE (kernel/src/main.rs), 0 when it has none.
    la   t1, AZOS_IRQ_STACK_BASE
    slli t3, tp, 3
    add  t1, t1, t3
    ld   t1, 0(t1)                   # base of this hart's stack
    beqz t1, trap_call_here          # none (cannot happen once armed): stay
    li   t2, IRQ_STACK_SIZE
    sub  t4, sp, t1
    bltu t4, t2, trap_call_here      # already on it: nested, keep going

    add  t1, t1, t2                  # slot top; stacks grow down
    mv   t0, sp                      # remember the frame
    mv   sp, t1
    addi sp, sp, -16
    sd   t0, 0(sp)                   # the frame address, below the handler
    call riscv64_trap_handler
    ld   sp, 0(sp)                   # back onto the frame
    mv   s2, a0                      # Save SATP in callee-saved s2

    # A timer or an IPI that wants the scheduler only RAISES A FLAG, and this
    # is where it is spent.  `schedule()` switches by saving `sp` into the
    # outgoing task's TCB, and a shared per-hart stack is not a place a task
    # can be resumed from: the next interrupt on this hart would reset sp to
    # the top and overwrite the frame the task was sleeping on.  sp is back
    # on the task stack here, which is the only place that switch is safe.
    #
    # ONLY ON THIS PATH.  Every syscall is an exception and reaches
    # `trap_call_here` instead, so it does not pay for a call, a hart-id read
    # and an atomic swap it can never need -- the syscall floor is measured
    # against Linux and is not a place to spend instructions.  A task that
    # yields inside a syscall calls the scheduler itself, as it always did.
    #
    # s2 carries the SATP across this call.  It is callee-saved, so the Rust
    # side gives it back, and interrupts stay off until the sret below.
    mv   a0, sp                      # trap_resched(frame): the frame is at sp
    call trap_resched
    j    trap_return

trap_call_here:
    call riscv64_trap_handler
    mv   s2, a0                      # Save SATP in callee-saved s2

    # Fall through to trap_return

#
# trap_return - Restore state and return from trap
#
# O3.1-nest: `sstatus` (the frame's OWN snapshot, taken at trap entry) is
# written FIRST, before `sscratch` or `sepc` are touched, for the same
# reason `process.rs`'s `sret_to_user`/`sret_to_user_forked` write `sstatus`
# before `sepc`/`sscratch` on the way IN: whichever CSR closes SIE has to go
# first, or a trap taken in the gap sees a live SIE the frame never asked
# for.
#
# THE BUG THIS CLOSES.  With IRQs enabled inside a syscall nothing
# clears the live SIE bit between the syscall body and here — the frame's
# TF_SSTATUS has SIE=0 (hardware always clears it on entry), but that value
# only reaches the CSR once `csrw sstatus` executes, and the old code ran
# it LAST.  In the gap after `csrw sscratch, t1` below and before that
# write, a live timer with SIE=1 takes a trap that reads the CURRENT
# (unrestored) `sscratch` — already the U-mode return value — as if it were
# a valid kernel SP, allocates ITS frame at `sscratch - TRAP_FRAME_SIZE`
# (the syscall's own, not-yet-restored frame, since `sscratch` was set to
# exactly `frame + TRAP_FRAME_SIZE`), and records `TF_SP = sscratch`
# (`save_smode_sp`'s `addi t0, sp, TRAP_FRAME_SIZE`) instead of the true
# pre-trap `sp` — off by +TRAP_FRAME_SIZE. That nested trap's own
# `trap_return` then resumes execution one frame too high: past the top of
# THIS task's `TASK_STACKS` slot and into the bottom of the next one, so
# the next register save this task makes lands on another task's kernel
# stack. Measured (see the O3.1 notes above): USER register values
# (ipctest's `FORK_CANARY`, its shm VA) turning up as return addresses on
# OTHER tasks' (`net-poll`, `flight-ctrl`) kernel stacks, always at that
# same +TRAP_FRAME_SIZE offset. A second, narrower instance of the same
# class sits between the old `csrw sepc` and `csrw sstatus`: sepc already
# holds the resume address, SIE is still live, and a trap in that gap
# clobbers sepc with kernel text (the exact hazard `sret_to_user`'s comment
# documents on the way in). Writing `sstatus` first closes both gaps in one
# move, before `sscratch` or `sepc` becomes observable. Zero added
# instructions: the write is moved, not duplicated (see the `ld` below,
# which keeps the same register live for the K-C16b check without
# re-issuing the `csrw`).
trap_return:
    # Same CSR order as before (sstatus, then sscratch, then sepc), one SPP
    # test instead of two (SYSFLOOR: the U-mode path is 9 instructions, was
    # 13): `t0` keeps the SPP bit and `t1` the resume pc across the branch,
    # so neither TF_SSTATUS nor TF_SEPC is loaded twice and the U-mode path
    # falls through with no `j`.
    ld t0, TF_SSTATUS(sp)       # Load saved sstatus
    csrw sstatus, t0            # O3.1-nest: closes SIE (if the frame says so)
                                 # before sscratch/sepc below become live traps.
    ld t1, TF_SEPC(sp)          # resume pc; a load, not yet observable
    andi t0, t0, SSTATUS_SPP    # Check SPP bit
    bnez t0, restore_to_smode

    # Returning to U-mode: set sscratch = kernel SP for next trap
    addi t0, sp, TRAP_FRAME_SIZE
    csrw sscratch, t0
    csrw sepc, t1

    # K-C16b (separate finding from K-C16, same file): restore tp ONLY when
    # returning to U-mode.
    #
    # Returning to U-mode, the frame holds the user's own tp — give it back.
    # Returning to S-mode the frame holds the tp of the hart this trap was
    # TAKEN on, which is not necessarily the hart we are returning on: a task
    # preempted by a timer IRQ can be migrated, and the hart that switched it
    # back in kept its own id in tp (context_switch.S never loads a task's
    # saved tp, K-A11).  Reloading the stale frame value here would make this
    # hart run as the one the trap was taken on.  The tp the hart is
    # currently running with is the correct one, so leave it alone:
    # `restore_to_smode` never loads it.
    #
    # K1 L14: before the user's tp replaces this hart's id, publish the root
    # the `csrw satp` below installs (`AZOS_HART_SATP[tp]`, tlb.rs), fenced,
    # as context_switch.S and x86_64's trap_return publish before theirs: a
    # remote `tlb::shootdown` either sees it or this hart's walk after the
    # sfence sees the shooter's PTE store. Only the U-mode path: s2 is a satp
    # only for an exec consumed on a syscall, which returns to U. t3/t4 come
    # back from the frame in `restore_regs`.
    beqz s2, 1f
    li   t3, MAX_HARTS          # AZOS_HART_SATP is NR_CPUS long
    bgeu tp, t3, 1f
    la   t3, AZOS_HART_SATP
    slli t4, tp, 3
    add  t3, t3, t4
    sd   s2, 0(t3)
    fence rw, rw
1:
    ld x4, 32(sp)               # SPP=0 -> returning to U-mode: user's own tp

restore_regs:
    # Switch page table if needed (s2 = SATP from trap_handler, checked
    # BEFORE s2 is restored from the frame below)
    beqz s2, skip_pt_switch
    csrw satp, s2
    sfence.vma zero, zero

skip_pt_switch:
    # Restore general-purpose registers
    ld x1,   8(sp)    # ra
    # x2 (sp) restored last
    ld x3,  24(sp)    # gp
    # x4 (tp) restored above, U-mode returns only — see K-C16b
    ld x5,  40(sp)    # t0
    ld x6,  48(sp)    # t1
    ld x7,  56(sp)    # t2
    ld x8,  64(sp)    # s0/fp
    ld x9,  72(sp)    # s1
    ld x10, 80(sp)    # a0
    ld x11, 88(sp)    # a1
    ld x12, 96(sp)    # a2
    ld x13, 104(sp)   # a3
    ld x14, 112(sp)   # a4
    ld x15, 120(sp)   # a5
    ld x16, 128(sp)   # a6
    ld x17, 136(sp)   # a7
    ld x18, 144(sp)   # s2
    ld x19, 152(sp)   # s3
    ld x20, 160(sp)   # s4
    ld x21, 168(sp)   # s5
    ld x22, 176(sp)   # s6
    ld x23, 184(sp)   # s7
    ld x24, 192(sp)   # s8
    ld x25, 200(sp)   # s9
    ld x26, 208(sp)   # s10
    ld x27, 216(sp)   # s11
    ld x28, 224(sp)   # t3
    ld x29, 232(sp)   # t4
    ld x30, 240(sp)   # t5
    ld x31, 248(sp)   # t6

    # Restore SP last
    ld x2, TF_SP(sp)

    # Return from trap
    sret

restore_to_smode:
    # Returning to S-mode: sscratch stays 0; the kernel tp stays (K-C16b).
    csrw sscratch, zero
    csrw sepc, t1
    j restore_regs

.if SYSCALL_LEAN
# ── Chain E commit 8: a native task's syscall saves only what it must ──────
#
# THE CONTRACT (crates/core/abi/src/syscall_nr.rs, "Register contract"): on
# return from a native syscall ring 3 may rely on s0-s11, sp, gp, tp, ra and
# the call's output registers (a0, and a1-a6 when the call writes them)
# only. t0-t6 and a7 are clobbered. So this path does not store them, and
# returns them ZEROED: what the kernel left in them (kernel pointers, this
# task's kernel stack top) never reaches ring 3. ra is kept although the
# calling convention makes it caller-saved: a stub that declared it
# clobbered made every leaf around a syscall save and restore it (measured
# on vsbench, fork+exit +3.3% and clock [vdso] +8% on riscv64), and keeping
# it here costs one store.
#
# WHO TAKES IT. A U-mode trap whose scause is the `ecall`-from-U cause AND
# whose frame tag (TF_TAG, the regs[0] slot no trap writes) says the same:
# the tag is written once, at the task's first entry to U-mode, and is 0 for
# a Linux-personality task, which keeps the Linux ABI (every register but
# the return preserved) through the full save above. An interrupt or a fault
# from U-mode has another cause and goes to `trap_save_rest` too.
#
# WHAT READS THE FRAME AFTERWARDS. The slots of t0-t6 hold whatever an
# earlier full save of this task left there (or zero: the first entry clears
# them). Nothing on a native syscall reads them: the fork snapshot clears
# them (`clear_syscall_clobbers`, crates/core/sched/src/scheduler/mod.rs, over
# `SYSCALL_CLOBBERED`, arch/riscv/src/trap.rs), the exec
# hand-off zeroes every slot but the tag (`exec_enter`,
# kernel/src/entry/riscv64/trap.rs), the IPC fast path touches sepc and a0-a6,
# signal delivery and syscall restart are the Linux personality's only.
#
# COST. 7 stores fewer than the full save, against a csrr/ld/bne that every
# U-mode trap pays to be classified (the csrr's value is stored, not read
# twice); on the way out no SPP test (an `ecall` from U returns to U), no
# stval read, and an `li` for each clobbered register instead of its `ld`.
trap_from_user:
    addi sp, sp, -TRAP_FRAME_SIZE
    sd x10, 80(sp)    # a0
    sd x11, 88(sp)    # a1
    csrr a0, scause
    ld   a1, TF_TAG(sp)
    bne  a0, a1, trap_save_rest      # not a native task's syscall: full save
.if !UDF_LEAN_CANARY
    li   a1, 8                       # tag 0 (Linux task) equals scause 0: test the cause itself
    bne  a0, a1, trap_save_rest
.endif

    # a0 = scause, a1 = the tag; the user's own a0/a1 are in the frame.
    sd x1,   8(sp)    # ra
    sd x3,  24(sp)    # gp
    sd x4,  32(sp)    # tp
    sd x8,  64(sp)    # s0/fp
    sd x9,  72(sp)    # s1
    sd x12, 96(sp)    # a2
    sd x13, 104(sp)   # a3
    sd x14, 112(sp)   # a4
    sd x15, 120(sp)   # a5
    sd x16, 128(sp)   # a6
    sd x17, 136(sp)   # a7 (the number; read by the dispatch and the tracepoints)
    sd x18, 144(sp)   # s2
    sd x19, 152(sp)   # s3
    sd x20, 160(sp)   # s4
    sd x21, 168(sp)   # s5
    sd x22, 176(sp)   # s6
    sd x23, 184(sp)   # s7
    sd x24, 192(sp)   # s8
    sd x25, 200(sp)   # s9
    sd x26, 208(sp)   # s10
    sd x27, 216(sp)   # s11
    # t0-t6 (x5-x7, x28-x31): not stored, see above.

    csrr a1, sscratch
    sd   a1, TF_SP(sp)               # regs[2] = user SP
    csrw sscratch, zero              # Mark: now in S-mode

    # K-C16, as on the full path: the kernel tp from this hart's own vector.
    csrr a1, stvec
    lw   tp, -4(a1)
    csrr a1, sepc
    sd   a1, TF_SEPC(sp)
    csrr a1, sstatus
    sd   a1, TF_SSTATUS(sp)
    # FS off for the kernel; the frame keeps the user's. An sstatus write
    # serialises the pipeline, so none when it is already off.
    li   t1, SSTATUS_FS
    and  t2, a1, t1
    beqz t2, .Llean_fs_off
    csrc sstatus, t1
.Llean_fs_off:
    sd   zero, TF_STVAL(sp)          # an `ecall` has no faulting value
    sd   a0, TF_SCAUSE(sp)

    # A syscall is an exception: the handler runs on this stack (see the
    # interrupt-stack note above), and only the interrupt path reschedules.
    # The class and the cause are known here, so no `riscv64_trap_handler`
    # decode: the syscall's own entry, with the trap handler's guards.
    mv   a0, sp
.if IPC_FAST_ENTRY
    # Chain E cut 7: a7 = IPC_FAST_LO or IPC_FAST_LO + 4 exactly when
    # (a7 - IPC_FAST_LO) & ~4 is 0. Those two go straight to the frame that
    # runs the fast path (`riscv64_fast_ipc_syscall`); three instructions
    # on every other native syscall.
    addi t0, a7, -IPC_FAST_LO
    andi t0, t0, -5
    beqz t0, .Lnative_fast_ipc
.endif
    call riscv64_native_syscall      # a0 = the SATP to switch to, or 0

    # The native exit: sp = the frame, a0 = the SATP or 0. Also entered from
    # `riscv64_ipc_resume_stub` below (Chain E commit 9).
trap_native_return:
    # O3.1-nest, as `trap_return`: sstatus first, so SIE is closed before
    # sscratch or sepc are live. An `ecall` from U returns to U (SPP=0 in the
    # frame; the exec hand-off writes SPP=0 too), so there is no SPP test.
    ld   t0, TF_SSTATUS(sp)
    csrw sstatus, t0
    ld   t1, TF_SEPC(sp)
    addi t2, sp, TRAP_FRAME_SIZE
    csrw sscratch, t2                # kernel SP for the next trap
    csrw sepc, t1
    beqz a0, .Lnative_no_pt_switch
    # Published first, as `trap_return` does (K1 L14); tp is still this
    # hart's id, and t3/t4 are zeroed below.
    li   t3, MAX_HARTS
    bgeu tp, t3, 1f
    la   t3, AZOS_HART_SATP
    slli t4, tp, 3
    add  t3, t3, t4
    sd   a0, 0(t3)
    fence rw, rw
1:
    csrw satp, a0
    sfence.vma zero, zero
.Lnative_no_pt_switch:
    ld x1,   8(sp)    # ra
    ld x3,  24(sp)    # gp
    ld x4,  32(sp)    # tp: the user's own (K-C16b)
    ld x8,  64(sp)    # s0/fp
    ld x9,  72(sp)    # s1
    ld x10, 80(sp)    # a0: the result
    ld x11, 88(sp)    # a1-a6: the call's outputs, or its own inputs
    ld x12, 96(sp)
    ld x13, 104(sp)
    ld x14, 112(sp)
    ld x15, 120(sp)
    ld x16, 128(sp)
    ld x18, 144(sp)   # s2
    ld x19, 152(sp)   # s3
    ld x20, 160(sp)   # s4
    ld x21, 168(sp)   # s5
    ld x22, 176(sp)   # s6
    ld x23, 184(sp)   # s7
    ld x24, 192(sp)   # s8
    ld x25, 200(sp)   # s9
    ld x26, 208(sp)   # s10
    ld x27, 216(sp)   # s11
.if SYSCALL_ABI_CANARY
    li   t0, SYSCALL_ABI_CANARY_A1
    bne  a1, t0, .Lnative_no_canary
    xori s3, s3, 1                   # the canary: one callee-saved bit lost
.Lnative_no_canary:
.endif
    # The clobbered registers, zeroed: t0-t2 hold sstatus, sepc and this
    # task's kernel stack top right now.
    li x5,  0         # t0
    li x6,  0         # t1
    li x7,  0         # t2
    li x17, 0         # a7
    li x28, 0         # t3
    li x29, 0         # t4
    li x30, 0         # t5
    li x31, 0         # t6
    ld x2, TF_SP(sp)  # user SP, last
    sret

.if IPC_FAST_ENTRY
.Lnative_fast_ipc:
    call riscv64_fast_ipc_syscall    # a0 = the SATP to switch to, or 0
    j    trap_native_return
.endif
.endif

.size trap_entry_common, . - trap_entry_common

# ── Chain E commit 9: the IPC fast path's resume point ──────────────────────
#
# Kconfig IPC_FASTPATH_RESUME (crates/core/syscall/src/fastpath.rs, "Resume
# points"). A task that blocked in the fast path's hand-off from a U-mode
# `ecall` left this stub and its trap frame as its resume point. The fast
# path that claimed it finished its syscall for it (the result and the extra
# return registers in the frame, sepc past the `ecall`) and pointed its saved
# context here, so `context_switch` arrives (`jr` to CTX_PC) with sp = that
# frame (CTX_SP), a1 = this task (its `new`), tp = this hart, interrupts off
# and the task's address space installed. The frames it blocked in are
# abandoned. First `azos_ipc_fast_exit` when the switch left a Zombie to reap
# (`finish_switch`), or always when this build has checks on the return to
# U-mode (RESUME_EXIT_CALL: lockdep, ctx-probe); then the exit
# the entry took: the native
# one for a frame the native entry saved (tagged, as `trap_from_user` tests
# it), `trap_return` for a fully saved one; no address-space write (0).
.global riscv64_ipc_resume_stub
.balign 4
riscv64_ipc_resume_stub:
.if RESUME_EXIT_CALL
    call azos_ipc_fast_exit
.else
    ld   t0, TASK_REAP_OFFSET(a1)
    beqz t0, 1f
    call azos_ipc_fast_exit
1:
.endif
.if SYSCALL_LEAN
    ld   t0, TF_TAG(sp)
    li   t1, 8                       # scause: environment call from U-mode
    li   a0, 0
    beq  t0, t1, trap_native_return
.endif
    li   s2, 0
    j    trap_return
.size riscv64_ipc_resume_stub, . - riscv64_ipc_resume_stub
