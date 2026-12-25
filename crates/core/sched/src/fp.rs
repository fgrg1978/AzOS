// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Tasks of every personality on riscv64 take the F/D file on first use, then it is reloaded eagerly. A trap after every switch would leave the previous task's registers visible (LazyFP, CVE-2018-3665).
//! Save only when `FS = Dirty`. Every task's thread pointer moves with the task.

use core::sync::atomic::{AtomicU64, Ordering};
use azos_arch::{ArchImpl, ArchPlatform, ThreadPointer, ARCH};
use azos_arch_api::{LazyFp, UserFp};
use crate::task::MAX_TASKS;

pub static USER_FP: LazyFp<ArchImpl, MAX_TASKS> = LazyFp::new();

const TP: ThreadPointer = <ArchImpl as ArchPlatform>::THREAD_POINTER;

/// riscv64 only. Other ISAs compile none of the F/D switch.
pub const SWITCH_STATE: bool = cfg!(all(target_arch = "riscv64", target_os = "none"));

/// First switch-in loads 0, never the previous task's pointer. The FP tag is this TID, so the slot's previous state is not reused.
pub fn reset(idx: usize) {
    if idx < MAX_TASKS && TLS_SLOTS != 0 {
        TLS[idx].store(0, Ordering::Relaxed);
    }
}

/// Saved as the task leaves, except [`ThreadPointer::InFrame`], where the trap frame holds it.
const TLS_SLOTS: usize = if matches!(TP, ThreadPointer::InFrame) { 0 } else { MAX_TASKS };
static TLS: [AtomicU64; TLS_SLOTS] = [const { AtomicU64::new(0) }; TLS_SLOTS];

/// `exists` is false when the leaving slot was freed and may already belong to someone else: nothing is written there.
#[inline]
pub fn switch(cpu: usize, exists: bool, next: usize, next_tid: u32) {
    // Gate canary only (`linux-abi-fp-canary`): nothing follows the task.
    if SWITCH_STATE && !cfg!(feature = "linux-abi-fp-canary") {
        if ARCH.fp_live(cpu) != 0 {
            release_live(cpu, exists);
        }
        acquire(cpu, (next, next_tid));
    }
}

/// From the scheduler's switch, or [`unpark`]: interrupts are off, no file is live on `cpu`, and `next` is parked, about to run here.
#[inline]
fn acquire(cpu: usize, next: (usize, u32)) {
    // SAFETY: the two callers' state, above.
    unsafe { USER_FP.acquire(&ARCH, cpu, next) }
}

#[inline(never)]
fn release_live(cpu: usize, exists: bool) {
    // SAFETY: interrupts are off in the scheduler's switch.
    unsafe { USER_FP.release(&ARCH, cpu, exists) }
}

/// Before the hart may lose its registers with the task still current: save the task's file, as a switch away does.
/// Interrupts off until [`unpark`]. Nothing on an ISA whose file the switch does not move.
pub fn park() {
    // percpu-hint: the caller keeps interrupts off until [`unpark`]
    let cpu = crate::smp::current_cpu_id();
    if SWITCH_STATE && ARCH.fp_live(cpu) != 0 {
        release_live(cpu, true);
    }
}

/// The hart is back, or never lost them: load the file [`park`] saved.
pub fn unpark() {
    if let Some(cur) = crate::scheduler::current_task_slot().filter(|_| SWITCH_STATE) {
        // percpu-hint: interrupts are off since [`park`]
        acquire(crate::smp::current_cpu_id(), cur);
    }
}

/// `true` retries the instruction: `FS = Off` is first use of the F/D file. `false` is a real illegal instruction.
pub fn first_use(frame: usize, sstatus: u64) -> bool {
    #[cfg(all(target_arch = "riscv64", target_os = "none"))]
    {
        if sstatus & azos_arch::user_fp::SSTATUS_FS_MASK != 0 {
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

/// The child starts with the parent's state if the parent has used the file, and loads it on its own first use.
pub fn fork_copy(child: usize, child_tid: u32) {
    #[cfg(all(target_arch = "riscv64", target_os = "none"))]
    {
        use azos_arch::Interrupts;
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

/// `None` when this task has not used the F/D file. riscv64 only.
pub fn frame_save() -> Option<[u64; 33]> {
    #[cfg(all(target_arch = "riscv64", target_os = "none"))]
    {
        use azos_arch::Interrupts;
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

/// Puts back a signal frame's F/D file. riscv64 only. Anything else is ignored.
pub fn frame_load(a: &[u64; 33]) {
    #[cfg(all(target_arch = "riscv64", target_os = "none"))]
    {
        use azos_arch::Interrupts;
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

/// A new slot's pointer is 0. Caller has interrupts off. InFrame (`tp`): the trap frame keeps it.
/// UserWritten (`TPIDR_EL0`): user mode writes it, so it is read back as `prev` leaves.
/// bounds tests on every switch. Gate canaries: `tpidr-foreign-only-canary`
/// keeps it only for a Linux task, the old rule (ktests
/// `native_tasks_keep_tpidr_el0` and `new_task_starts_with_tpidr_el0_zero`
/// are `not ok`); `linux-abi-fp-canary` keeps it for every task but a Linux
/// one.
///
/// KernelWritten (FS base): nothing is read back. The slot changes only when this task writes it, or when the slot is claimed again after the switch away. Selectors return to null.
/// Gate canary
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

/// KernelWritten updates the slot and the register together, interrupts off, and clears user selectors. UserWritten writes the register only. InFrame leaves it to the caller's frame.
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

/// Exec starts with no FP state and no thread pointer. riscv64's `tp` is zeroed with the rest of the frame.
/// Gate canary `exec-regs-canary`: the pointer is kept.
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
