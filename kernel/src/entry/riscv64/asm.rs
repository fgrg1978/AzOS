// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The riscv64 entry asm (`asm/*.S`), assembled into the kernel with the
//! constants each file takes from the Rust structs and Kconfig.

use core::arch::global_asm;
use crate::*;

// Include boot assembly
// All these .S files are RISC-V; lives in entry/riscv64/asm per Item 2
// Stage 3 batch 7 (per-arch entry organisation).  aarch64 boot/trap asm
// sits in entry/aarch64/asm — currently a stub README; will get the real
// asm in Stage 5 when the kernel boots on that ISA. (x86_64's entry/
// scaffolding was deleted.)
// `max_harts` is injected rather than duplicated: both files size per-hart
// tables (`secondary_stacks`, K-C16's trap vectors) and a hand-written `.equ`
// in each is exactly the class of constant that drifts out of sync silently —
// here the symptom would be a hart writing outside its own slot.
#[cfg(target_arch = "riscv64")]
global_asm!(
    include_str!("asm/boot.S"),
    max_harts = const MAX_HARTS,
    // Kconfig `KASLR` not `n`: the image is linked position-independent, and
    // boot.S picks its base, applies its relocations and jumps to it
    // through `riscv64_early_kaslr`.
    kaslr = const azos_arch::mmu::kaslr::ENABLED as u8,
    r_relative = const azos_arch_api::kaslr::R_RISCV_RELATIVE,
    sstatus_entry_clear = const azos_arch::cpu::SSTATUS_ENTRY_CLEAR,
    sbi_legacy_putchar = const azos_arch::firmware::EXT_LEGACY_PUTCHAR,
    early_trap_canary = const cfg!(feature = "early-trap-canary") as u8,
    early_trap_secondary_canary = const cfg!(feature = "early-trap-secondary-canary") as u8,
);

// Include trap entry assembly.
// B2-01: the six TrapFrame layout constants (TRAP_FRAME_SIZE, TF_SEPC,
// TF_SSTATUS, TF_SCAUSE, TF_STVAL, TF_SP) used to be `.equ`-hand-written in
// trap_entry.S with a comment claiming they matched "arch/facade/src/
// trap.rs" — a facade that only re-exports; the struct lives in
// arch/riscv/src/trap.rs and had no compile-time link to that
// comment at all. Injected here the same way task_satp_off/context_saving_off
// are below: size_of!/offset_of! read the real struct, so a field added
// before `sepc` moves every one of these automatically instead of silently
// disagreeing with a hand-copied number.
#[cfg(target_arch = "riscv64")]
global_asm!(
    include_str!("asm/trap_entry.S"),
    max_harts = const MAX_HARTS,
    irq_stack_size = const IRQ_STACK_SIZE,
    trap_frame_size = const core::mem::size_of::<TrapFrame>(),
    tf_sepc = const core::mem::offset_of!(TrapFrame, sepc),
    tf_sstatus = const core::mem::offset_of!(TrapFrame, sstatus),
    tf_scause = const core::mem::offset_of!(TrapFrame, scause),
    tf_stval = const core::mem::offset_of!(TrapFrame, stval),
    // regs[2] = saved SP (x2); the asm's `TF_SP(sp)` accesses assume `regs`
    // sits at offset 0 (see the assert next to TrapFrame in trap.rs) — this
    // still reads the offset rather than hardcoding it so a reordering of
    // TrapFrame's own fields cannot silently break the SP save/restore.
    tf_sp = const core::mem::offset_of!(TrapFrame, regs) + 2 * 8,
    // Chain E commit 8: the native syscall path (Kconfig
    // SYSCALL_LEAN_ENTRY), the frame tag in the never-saved x0 slot, and
    // the canary that flips one callee-saved bit on its exit.
    syscall_lean = const azos_limits::SYSCALL_LEAN_ENTRY as u32,
    tf_tag = const core::mem::offset_of!(TrapFrame, regs),
    syscall_abi_canary = const cfg!(feature = "syscall-abi-canary") as u32,
    udf_lean_canary = const cfg!(feature = "udf-lean-canary") as u32,
    sstatus_off_kernel = const TRAP_SUM_OFF,
    sstatus_off_user = const TRAP_SUM_OFF | TRAP_FS_OFF,
    sstatus_fs = const TRAP_FS_OFF,
    syscall_abi_canary_a1 = const azos_abi::syscall_nr::SYSCALL_ABI_CANARY_A1,
    // Chain E commit 9: the IPC fast path's resume stub reads the task's
    // `reap_on_resume` (Kconfig IPC_FASTPATH_RESUME).
    task_reap_off = const core::mem::offset_of!(azos_sched::task::Task, reap_on_resume),
    resume_exit_call = const azos_sched::scheduler::IPC_FAST_EXIT_CALL as u32,
    // Chain E cut 7: the native path's branch for the two IPC fast calls.
    ipc_fast_entry = const IPC_FAST_ENTRY as u32,
    ipc_fast_lo = const IPC_FAST_LO,
    // The kernel stack window's overflow test (`KSTACK_CHECK`).
    kstack_bit = const azos_mm::kstack::OVERFLOW_BIT,
    kstack_wshift = const azos_mm::kstack::WINDOW_SHIFT,
    kstack_wtag = const azos_mm::kstack::WINDOW_TAG,
);
/// Canary `rv-sum-entry-canary`: the handler keeps `SUM`.
#[cfg(target_arch = "riscv64")]
const TRAP_SUM_OFF: usize = if cfg!(feature = "rv-sum-entry-canary") { 0 } else { azos_arch::cpu::SSTATUS_SUM };
/// Canary `rv-fs-entry-canary`: a syscall from ring 3 keeps FS.
#[cfg(target_arch = "riscv64")]
const TRAP_FS_OFF: usize = if cfg!(feature = "rv-fs-entry-canary") { 0 } else { azos_arch::cpu::SSTATUS_FS_MASK };
// `addi t0, t0, -KSTACK_WTAG` takes a 12-bit immediate.
#[cfg(target_arch = "riscv64")]
const _: () = assert!(azos_mm::kstack::WINDOW_TAG < 2048);

// Include context switch assembly.
// Phase 12: when rvv feature is active, use the RVV-aware variant.
// TASK_SATP_OFFSET is injected at compile time via offset_of! — if someone
// adds fields before task_satp, the offset updates automatically.
#[cfg(target_arch = "riscv64")]
#[cfg(not(feature = "rvv"))]
global_asm!(
    include_str!("asm/context_switch.S"),
    ctx_ra = const core::mem::offset_of!(azos_sched::task::TaskContext, ra),
    ctx_sp = const core::mem::offset_of!(azos_sched::task::TaskContext, sp),
    ctx_s0 = const core::mem::offset_of!(azos_sched::task::TaskContext, callee.s0),
    ctx_s1 = const core::mem::offset_of!(azos_sched::task::TaskContext, callee.s1),
    ctx_s2 = const core::mem::offset_of!(azos_sched::task::TaskContext, callee.s2),
    ctx_s3 = const core::mem::offset_of!(azos_sched::task::TaskContext, callee.s3),
    ctx_s4 = const core::mem::offset_of!(azos_sched::task::TaskContext, callee.s4),
    ctx_s5 = const core::mem::offset_of!(azos_sched::task::TaskContext, callee.s5),
    ctx_s6 = const core::mem::offset_of!(azos_sched::task::TaskContext, callee.s6),
    ctx_s7 = const core::mem::offset_of!(azos_sched::task::TaskContext, callee.s7),
    ctx_s8 = const core::mem::offset_of!(azos_sched::task::TaskContext, callee.s8),
    ctx_s9 = const core::mem::offset_of!(azos_sched::task::TaskContext, callee.s9),
    ctx_s10 = const core::mem::offset_of!(azos_sched::task::TaskContext, callee.s10),
    ctx_s11 = const core::mem::offset_of!(azos_sched::task::TaskContext, callee.s11),
    ctx_pc = const core::mem::offset_of!(azos_sched::task::TaskContext, pc),
    ctx_tp = const core::mem::offset_of!(azos_sched::task::TaskContext, tp),
    task_satp_off = const core::mem::offset_of!(azos_sched::task::Task, task_satp),
    // context_saving is cleared straight from the asm (fence + sb) —
    // a Rust helper's Release store publishes the old task's stack as
    // reusable while still running ON that stack, so the helper must not
    // have a frame; injecting the offset keeps the asm store correct even
    // if fields move. (Passed to context_switch_rvv.S below as well: that file
    // clears the flag with the same tail, so the
    // two switches take the identical pair of offsets from this one site.)
    context_saving_off = const core::mem::offset_of!(azos_sched::task::Task, context_saving),
    // The TLB root table (`TLB_MAX_HARTS`) is the same Kconfig `NR_CPUS` long.
    tlb_max_harts = const MAX_HARTS,
    ipc_resume_points = const azos_syscall::fastpath::RESUME as u32,
    sstatus_sum = const azos_arch::cpu::SSTATUS_SUM,
    sum_switch_canary = const cfg!(feature = "rv-sum-switch-canary") as u32,
);
#[cfg(target_arch = "riscv64")]
#[cfg(feature = "rvv")]
global_asm!(
    include_str!("asm/context_switch_rvv.S"),
    ctx_ra = const core::mem::offset_of!(azos_sched::task::TaskContext, ra),
    ctx_sp = const core::mem::offset_of!(azos_sched::task::TaskContext, sp),
    ctx_s0 = const core::mem::offset_of!(azos_sched::task::TaskContext, callee.s0),
    ctx_s1 = const core::mem::offset_of!(azos_sched::task::TaskContext, callee.s1),
    ctx_s2 = const core::mem::offset_of!(azos_sched::task::TaskContext, callee.s2),
    ctx_s3 = const core::mem::offset_of!(azos_sched::task::TaskContext, callee.s3),
    ctx_s4 = const core::mem::offset_of!(azos_sched::task::TaskContext, callee.s4),
    ctx_s5 = const core::mem::offset_of!(azos_sched::task::TaskContext, callee.s5),
    ctx_s6 = const core::mem::offset_of!(azos_sched::task::TaskContext, callee.s6),
    ctx_s7 = const core::mem::offset_of!(azos_sched::task::TaskContext, callee.s7),
    ctx_s8 = const core::mem::offset_of!(azos_sched::task::TaskContext, callee.s8),
    ctx_s9 = const core::mem::offset_of!(azos_sched::task::TaskContext, callee.s9),
    ctx_s10 = const core::mem::offset_of!(azos_sched::task::TaskContext, callee.s10),
    ctx_s11 = const core::mem::offset_of!(azos_sched::task::TaskContext, callee.s11),
    ctx_pc = const core::mem::offset_of!(azos_sched::task::TaskContext, pc),
    task_satp_off = const core::mem::offset_of!(azos_sched::task::Task, task_satp),
    // Passed: this file now clears `context_saving` with the
    // same K-C23 fence+sb release tail as the scalar switch, so it needs the
    // same offset. It used to take only `task_satp_off` — and the scheduler
    // paid for that with twelve `cfg` sites that compiled the K-C24
    // double-dispatch protection out of every rvv build, the K1's included.
    context_saving_off = const core::mem::offset_of!(azos_sched::task::Task, context_saving),
    // rvv_ctx_switch's area slot and its owner tag; TaskContext.tp
    // is the hart id, not the task. The tid word is private to azos_sched,
    // which asserts it sits right after the TaskContext.
    task_tid_off = const core::mem::size_of::<azos_sched::task::TaskContext>(),
    task_slot_off = const core::mem::offset_of!(azos_sched::task::Task, stack_idx),
    ipc_resume_points = const azos_syscall::fastpath::RESUME as u32,
    sstatus_sum = const azos_arch::cpu::SSTATUS_SUM,
    sum_switch_canary = const cfg!(feature = "rv-sum-switch-canary") as u32,
    // The TLB root table (`TLB_MAX_HARTS`) is the same Kconfig `NR_CPUS` long.
    tlb_max_harts = const MAX_HARTS,
);
