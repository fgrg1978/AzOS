// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The riscv64 floating-point state of Linux tasks, and every task's thread
//! pointer.
//!
//! The kernel and every native image are `rv64imac`: none touches `f0..f31`,
//! and a native task runs with `sstatus.FS = Off`. A Linux image is usually
//! `rv64gc`/`lp64d` (musl's `setjmp` alone saves `fs0..fs11`), so a Linux
//! task gets the F/D file through the state machine every ISA shares
//! (`azos_arch_api::lazy_fp`) over riscv64's primitives
//! (`arch/riscv/src/user_fp.rs`):
//!
//! - A Linux task's first F/D instruction ever (or since an exec) traps
//!   (illegal instruction, `FS = Off` in its trap frame). [`first_use`] loads
//!   its state (zeroes for a task that never used the file), marks it live on
//!   this hart and sets `FS = Clean` in the frame; the instruction is retried.
//!   After that the state is loaded eagerly, so no trap and no stale register
//!   is visible to a task (a trap on first use after each switch would leave
//!   the previous task's values in the registers meanwhile: LazyFP,
//!   CVE-2018-3665).
//! - [`switch`] (called by `set_current_task`, the one place a hart changes
//!   task) saves a live state only if the task wrote it (`FS = Dirty` in its
//!   frame), and loads the arriving task's state if it has used the file,
//!   marking its frame `FS = Clean`.
//! - A fork child gets the parent's state installed ([`fork_copy`]); an exec
//!   starts clean ([`exec_reset`]).
//!
//! aarch64 and x86_64 drive the same machine from `kernel/src/entry/<isa>/fp.rs`
//! with the save in `context_switch.S`.
//!
//! Every task's thread pointer is its own on every ISA
//! ([`switch_thread_pointer`], also called by `set_current_task`). Where it
//! lives is the ISA's fact (`ArchPlatform::THREAD_POINTER`), and with it the
//! register protocol (`ArchPlatform::user_tp_*`); which tasks keep one, and
//! the per-slot copies, are this file's policy.

use core::sync::atomic::{AtomicU64, Ordering};
use azos_arch::{ArchImpl, ArchPlatform, ThreadPointer, ARCH};
use azos_arch_api::{LazyFp, UserFp};
use crate::task::MAX_TASKS;

/// Every task slot's saved user FP/SIMD state ([`azos_arch_api::lazy_fp`]).
/// aarch64 and x86_64 drive it from `kernel/src/entry/<isa>/fp.rs`.
pub static USER_FP: LazyFp<ArchImpl, MAX_TASKS> = LazyFp::new();

const TP: ThreadPointer = <ArchImpl as ArchPlatform>::THREAD_POINTER;

/// Does this build move a Linux task's riscv64 F/D file ([`switch_out`])?
/// Kconfig `PERSONALITY_LINUX` on riscv64 only; on the other ISAs `set_current_task`
/// compiles none of it.
pub const SWITCH_STATE: bool = azos_limits::PERSONALITY_LINUX && cfg!(all(target_arch = "riscv64", target_os = "none"));

/// A new task in slot `idx` has no thread pointer: its first switch in loads
/// 0 ([`switch_thread_pointer`]), never the value the hart's previous task
/// left. Its FP state is tagged with its TID, so it never sees the slot's
/// previous task's.
pub fn reset(idx: usize) {
    if idx < MAX_TASKS && TLS_SLOTS != 0 {
        TLS[idx].store(0, Ordering::Relaxed);
    }
}

/// Each task's thread pointer, saved when it leaves a hart
/// ([`ThreadPointer::UserWritten`]: aarch64 `TPIDR_EL0`, relibc's and musl's
/// thread pointer, a Linux class server's Linux `current`) or the value the
/// kernel last gave it ([`ThreadPointer::KernelWritten`]: x86_64 FS base,
/// musl's TLS for a Linux task, `SYS_THREAD_CREATE`'s `tls` for a native
/// thread; [`set_thread_pointer`]). None where it is in the trap frame.
const TLS_SLOTS: usize = if matches!(TP, ThreadPointer::InFrame) { 0 } else { MAX_TASKS };
static TLS: [AtomicU64; TLS_SLOTS] = [const { AtomicU64::new(0) }; TLS_SLOTS];

/// riscv64: `set_current_task` switches `cpu` to slot `next` (TID `next_tid`).
/// The task it leaves, if its state is live on this hart, is saved only if it
/// wrote it (`FS = Dirty` in its frame); the task that arrives gets its own
/// state back before it can run in user mode, if it has used the file. The
/// kernel never touches the F/D file in between. `exists`: the leaving task's
/// slot is still its own (a zombie's freed slot may belong to a new task, so
/// nothing is written to it). The two 32-register blocks are out of line, so
/// `do_schedule` keeps only the check that nothing is live and the arrival's
/// TID tag.
#[inline]
pub fn switch(cpu: usize, exists: bool, next: usize, next_tid: u32) {
    // Gate canary only (`linux-abi-fp-canary`): nothing follows the task.
    if SWITCH_STATE && !cfg!(feature = "linux-abi-fp-canary") {
        if ARCH.fp_live(cpu) != 0 {
            release_live(cpu, exists);
        }
        // SAFETY: interrupts are off in the scheduler's switch; `next` is
        // parked, about to run here.
        unsafe { USER_FP.acquire(&ARCH, cpu, (next, next_tid)) };
    }
}

#[inline(never)]
fn release_live(cpu: usize, exists: bool) {
    // SAFETY: interrupts are off in the scheduler's switch.
    unsafe { USER_FP.release(&ARCH, cpu, exists) }
}

/// An illegal-instruction trap from user mode, taken through the trap frame at
/// `frame` with the `sstatus` it holds: with `FS = Off`, from a Linux task, it
/// is that task's first use of the F/D file since it last left a hart. Gives it
/// the file and answers `true` (retry the instruction). `false`: a real
/// illegal instruction, or a native task.
pub fn first_use(frame: usize, sstatus: u64) -> bool {
    #[cfg(all(target_arch = "riscv64", target_os = "none"))]
    {
        if !azos_limits::PERSONALITY_LINUX || sstatus & azos_arch::user_fp::SSTATUS_FS_MASK != 0 || !crate::scheduler::current_is_foreign() {
            return false;
        }
        let Some(cur) = crate::scheduler::current_task_slot() else { return false };
        use azos_arch::Interrupts;
        let irq = ARCH.disable_all();
        // SAFETY: interrupts off; the task running on this hart, its own frame.
        let ok = unsafe { USER_FP.make_live(&ARCH, crate::smp::current_cpu_id(), Some(cur), frame) };
        ARCH.restore(irq);
        ok
    }
    #[cfg(not(all(target_arch = "riscv64", target_os = "none")))]
    {
        let _ = (frame, sstatus);
        false
    }
}

/// The current task forks child slot `child` (TID `child_tid`): the child
/// starts with the parent's state (Linux semantics) if the parent has used
/// the file, and loads it on its own first use.
pub fn fork_copy(child: usize, child_tid: u32) {
    #[cfg(all(target_arch = "riscv64", target_os = "none"))]
    {
        use azos_arch::Interrupts;
        if !azos_limits::PERSONALITY_LINUX {
            return;
        }
        let irq = ARCH.disable_all();
        let mut state = <ArchImpl as UserFp>::ZERO_STATE;
        // SAFETY: interrupts off; the child is parked until its hand-off.
        unsafe {
            if USER_FP.snapshot(&ARCH, crate::smp::current_cpu_id(), crate::scheduler::current_task_slot(), true, &mut state) {
                USER_FP.install(child, child_tid, &state);
            }
        }
        ARCH.restore(irq);
    }
    #[cfg(not(all(target_arch = "riscv64", target_os = "none")))]
    let _ = (child, child_tid);
}

/// The current Linux task's F/D file, for its signal frame; `None` when it has
/// not used the file (riscv64 only).
pub fn frame_save() -> Option<[u64; 33]> {
    #[cfg(all(target_arch = "riscv64", target_os = "none"))]
    {
        use azos_arch::Interrupts;
        if !azos_limits::PERSONALITY_LINUX {
            return None;
        }
        let irq = ARCH.disable_all();
        let mut state = <ArchImpl as UserFp>::ZERO_STATE;
        // SAFETY: interrupts off; the task running on this hart.
        let used = unsafe {
            USER_FP.snapshot(&ARCH, crate::smp::current_cpu_id(), crate::scheduler::current_task_slot(), true, &mut state)
        };
        ARCH.restore(irq);
        used.then_some(state.0)
    }
    #[cfg(not(all(target_arch = "riscv64", target_os = "none")))]
    None
}

/// `rt_sigreturn` puts back the F/D file a signal frame saved, for a task
/// that uses the file (riscv64 only; anything else is ignored).
pub fn frame_load(a: &[u64; 33]) {
    #[cfg(all(target_arch = "riscv64", target_os = "none"))]
    {
        use azos_arch::Interrupts;
        if !azos_limits::PERSONALITY_LINUX {
            return;
        }
        let irq = ARCH.disable_all();
        // SAFETY: interrupts off; the task running on this hart.
        unsafe {
            USER_FP.replace(
                &ARCH,
                crate::smp::current_cpu_id(),
                crate::scheduler::current_task_slot(),
                &azos_arch::user_fp::FdState(*a),
            )
        };
        ARCH.restore(irq);
    }
    #[cfg(not(all(target_arch = "riscv64", target_os = "none")))]
    let _ = a;
}

/// CPU `cpu` stops running slot `prev` and starts `next`: the thread pointer
/// becomes `next`'s. Called by `set_current_task` for EVERY switch, native or
/// Linux, kernel task or not, because every task can have one (relibc's and
/// musl's TLS, `SYS_THREAD_CREATE`'s `tls`, a Linux class server's
/// `current`). A new slot's is 0 ([`reset`]), so no task starts with the
/// one its hart's previous task left. The caller has interrupts off.
///
/// [`ThreadPointer::InFrame`] (riscv64 `tp`): nothing, the trap frame keeps
/// it; a new task's first entry zeroes it with the rest.
///
/// [`ThreadPointer::UserWritten`] (aarch64 `TPIDR_EL0`): user mode writes it
/// without a call, so it is read back as `prev` leaves (`mrs`, a store) and
/// `next`'s is written (a load, `msr`): four instructions and two slot
/// bounds tests on every switch. Gate canaries: `tpidr-foreign-only-canary`
/// keeps it only for a Linux task, the old rule (ktests
/// `native_tasks_keep_tpidr_el0` and `new_task_starts_with_tpidr_el0_zero`
/// are `not ok`); `linux-abi-fp-canary` keeps it for every task but a Linux
/// one.
///
/// [`ThreadPointer::KernelWritten`] (x86_64 FS base): the kernel writes the
/// register, so as `prev` leaves it holds `prev`'s slot value, or 0 if user
/// mode zeroed it with a selector load (a CPU that ran no task holds 0,
/// `enable_syscall`); nothing is read back. `prev`'s slot value cannot change
/// under the switch: only the task itself writes it ([`set_thread_pointer`]),
/// and a slot is reset ([`reset`]) only when it is claimed again, which for
/// an exited task is after the switch away from it (`finish_switch` frees a
/// Zombie's slot on the next task's stack). The register is written unless
/// both are 0 (`ArchPlatform::user_tp_to_load`): a native task without a
/// thread pointer, the common case, pays two loads and a test. The FS and GS
/// selectors user mode may have loaded do not follow it either: they go back
/// to null (two selector reads per switch, the load out of line). The user
/// GS base is 0 for every task (`x86_64_enter_user`, and a fork child takes
/// its parent's), so nothing is kept for it. Gate canary
/// `fs-base-cache-canary`: the old rule (an equal base is not rewritten,
/// selectors are left) — ktests `fs_selector_load_keeps_the_next_task_s_fs_base`
/// and `fs_gs_selectors_do_not_follow_a_task` are `not ok`.
#[inline]
pub fn switch_thread_pointer(_cpu: usize, prev: usize, next: usize) {
    match TP {
        ThreadPointer::InFrame => {}
        ThreadPointer::UserWritten => {
            let keeps = |idx: usize| {
                if cfg!(feature = "linux-abi-fp-canary") {
                    !crate::scheduler::slot_is_foreign(idx)
                } else if cfg!(feature = "tpidr-foreign-only-canary") {
                    crate::scheduler::slot_is_foreign(idx)
                } else {
                    true
                }
            };
            if prev < MAX_TASKS && keeps(prev) {
                TLS[prev].store(ARCH.user_tp_read(), Ordering::Relaxed);
            }
            if next < MAX_TASKS && keeps(next) {
                ARCH.user_tp_write(TLS[next].load(Ordering::Relaxed));
            }
        }
        ThreadPointer::KernelWritten => {
            let canary = cfg!(feature = "fs-base-cache-canary");
            if !canary {
                ARCH.user_tp_forget_selectors();
            }
            let base = |idx: usize| if idx < MAX_TASKS { TLS[idx].load(Ordering::Relaxed) } else { 0 };
            let (have, want) = (base(prev), base(next));
            let load = if canary && have == want { None } else { ARCH.user_tp_to_load(have, want) };
            if let Some(b) = load {
                ARCH.user_tp_write(b);
            }
        }
    }
}

/// The current task's thread pointer becomes `base` now: a task's first
/// entry to user mode and an exec (whose old image may have loaded a
/// selector). [`ThreadPointer::KernelWritten`]: the slot's value and the
/// register change together with interrupts off, so no switch sees them
/// apart, and the user selectors go back to null.
/// [`ThreadPointer::UserWritten`]: the register alone (the slot takes it as
/// the task leaves). [`ThreadPointer::InFrame`]: the caller's frame holds it.
pub fn set_thread_pointer(base: u64) {
    match TP {
        ThreadPointer::InFrame => {}
        ThreadPointer::UserWritten => ARCH.user_tp_write(base),
        ThreadPointer::KernelWritten => {
            use azos_arch::Interrupts;
            let irq = ARCH.disable_all();
            if !cfg!(feature = "fs-base-cache-canary") {
                ARCH.user_tp_forget_selectors();
            }
            if let Some(me) = crate::scheduler::current_slot() {
                TLS[me].store(base, Ordering::Relaxed);
            }
            ARCH.user_tp_write(base);
            ARCH.restore(irq);
        }
    }
}

/// The current task execs a new image: it starts without FP state, and
/// (aarch64 `TPIDR_EL0`, x86_64 FS base and null FS/GS selectors) without a
/// thread pointer, as Linux starts it (arm64 `tls_thread_flush`, x86_64
/// `start_thread_common`). The old image's pointer used to ride into the
/// new one. riscv64's is `tp`, a general-purpose register the exec hand-off
/// zeroes with the rest. Gate canary `exec-regs-canary`: the pointer is kept.
pub fn exec_reset() {
    if crate::scheduler::current_slot().is_some() {
        if SWITCH_STATE {
            use azos_arch::Interrupts;
            let irq = ARCH.disable_all();
            // SAFETY: interrupts off; the task running on this hart.
            unsafe { USER_FP.discard(&ARCH, crate::smp::current_cpu_id(), crate::scheduler::current_task_slot()) };
            ARCH.restore(irq);
        }
        if cfg!(feature = "exec-regs-canary") {
            return;
        }
        match TP {
            ThreadPointer::InFrame => {}
            // The register only: the slot's copy is written as the task
            // leaves the hart ([`switch_thread_pointer`]).
            ThreadPointer::UserWritten => ARCH.user_tp_clear(),
            ThreadPointer::KernelWritten => set_thread_pointer(0),
        }
    }
}
