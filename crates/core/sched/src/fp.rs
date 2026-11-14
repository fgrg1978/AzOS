// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The riscv64 floating-point state of Linux tasks.
//!
//! The kernel and every native image are `rv64imac`: none touches `f0..f31`,
//! and a native task runs with `sstatus.FS = Off`. A Linux image is usually
//! `rv64gc`/`lp64d` (musl's `setjmp` alone saves `fs0..fs11`), so a Linux
//! task gets the F/D file on first use:
//!
//! - Its first FP instruction traps (illegal instruction, `FS = Off` in the
//!   frame). [`first_use`] marks the slot, zeroes the register file, sets
//!   `FS = Clean` in the frame and the instruction is retried.
//! - From then on [`switch`] (called by `set_current_task`, the one place a
//!   hart changes task) saves the outgoing task's file and loads the
//!   incoming one's, only for slots so marked. A native task pays two loads
//!   of a flag per switch, and only with Kconfig `PERSONALITY_LINUX`.
//! - A fork child inherits the parent's live file ([`fork_copy`]); an exec
//!   starts clean ([`exec_reset`]).
//!
//! aarch64 needs none of this: its kernel saves the FP/SIMD file of every
//! task already.
//!
//! Every task's thread pointer is its own on every ISA
//! ([`switch_thread_pointer`], also called by `set_current_task`). Where it
//! lives is the ISA's fact (`ArchPlatform::THREAD_POINTER`), and with it the
//! register protocol (`ArchPlatform::user_tp_*`); which tasks keep one, and
//! the per-slot copies, are this file's policy.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use azos_arch::{ArchImpl, ArchPlatform, ThreadPointer, ARCH};
use crate::task::MAX_TASKS;

const TP: ThreadPointer = <ArchImpl as ArchPlatform>::THREAD_POINTER;

/// `f0..f31` then `fcsr`.
#[repr(C, align(8))]
struct FpArea([u64; 33]);

static mut AREA: [FpArea; MAX_TASKS] = [const { FpArea([0; 33]) }; MAX_TASKS];
static USED: [AtomicBool; MAX_TASKS] = [const { AtomicBool::new(false) }; MAX_TASKS];

/// `sstatus.FS = Clean`.
pub const SSTATUS_FS_CLEAN: usize = 2 << 13;
/// The `sstatus.FS` field.
pub const SSTATUS_FS_MASK: usize = 3 << 13;

/// Does this build have tasks whose per-thread CPU state the out-of-line
/// path moves ([`switch_slow`])? Only a Linux task's riscv64 F/D file (Kconfig
/// `PERSONALITY_LINUX`); on the other ISAs `set_current_task` compiles none of it.
pub const SWITCH_STATE: bool = azos_limits::PERSONALITY_LINUX && cfg!(all(target_arch = "riscv64", target_os = "none"));

/// A new task in slot `idx` has not used the FP file, and has no thread
/// pointer: its first switch in loads 0 ([`switch_thread_pointer`]), never
/// the value the hart's previous task left.
pub fn reset(idx: usize) {
    if idx < MAX_TASKS {
        USED[idx].store(false, Ordering::Relaxed);
        if TLS_SLOTS != 0 {
            TLS[idx].store(0, Ordering::Relaxed);
        }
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

/// riscv64: save `prev`'s F/D file and load `next`'s, for the slots that use
/// it. Called by `set_current_task` on the switching hart before the switch,
/// and only when `prev` or `next` is a Linux task (its slot's switch flag is
/// set, [`SWITCH_STATE`]); the kernel itself never touches the FP file in
/// between. The other ISAs have nothing here: aarch64's FP/SIMD file is the
/// kernel's own lazy switch, x86_64's is the XSAVE switch. Out of line on
/// purpose: its two 32-register blocks inlined into `do_schedule` cost every
/// native switch (+90 on `switch-loaded`).
#[inline(never)]
pub fn switch_slow(prev: usize, next: usize) {
    // Gate canary only (`linux-abi-fp-canary`): nothing follows the task.
    if cfg!(feature = "linux-abi-fp-canary") || !SWITCH_STATE {
        return;
    }
    if prev < MAX_TASKS && prev != next && USED[prev].load(Ordering::Relaxed) {
        // SAFETY: the area of the slot this hart is leaving, written only
        // here and by `fork_copy` (for a child not yet runnable).
        unsafe { save(core::ptr::addr_of_mut!(AREA[prev]) as *mut u64) }
    }
    if next < MAX_TASKS && prev != next && USED[next].load(Ordering::Relaxed) {
        // SAFETY: the incoming slot's area, saved when it last left a hart.
        unsafe { load(core::ptr::addr_of!(AREA[next]) as *const u64) }
    }
}

/// An illegal-instruction trap from user mode with `FS = Off` in `sstatus`
/// (the frame's): if the current task is a Linux task, give it the FP file
/// and answer `true` (retry the instruction). `false`: a real illegal
/// instruction, or a native task.
pub fn first_use(sstatus: &mut u64) -> bool {
    if !azos_limits::PERSONALITY_LINUX || !cfg!(all(target_arch = "riscv64", target_os = "none")) {
        return false;
    }
    if *sstatus as usize & SSTATUS_FS_MASK != 0 || !crate::scheduler::current_is_foreign() {
        return false;
    }
    let Some(idx) = crate::scheduler::current_slot() else { return false };
    if !USED[idx].swap(true, Ordering::Relaxed) {
        // SAFETY: the live file, owned by the current task from now on.
        unsafe { zero() }
    }
    *sstatus |= SSTATUS_FS_CLEAN as u64;
    true
}

/// The current task forks child slot `child`: the child starts with the
/// parent's live file (Linux semantics), not yet runnable.
pub fn fork_copy(child: usize) {
    if !azos_limits::PERSONALITY_LINUX || !cfg!(all(target_arch = "riscv64", target_os = "none")) {
        return;
    }
    let Some(me) = crate::scheduler::current_slot() else { return };
    if child < MAX_TASKS && USED[me].load(Ordering::Relaxed) {
        // SAFETY: the child is parked before its hand-off; its area is not
        // read until it is first switched to.
        unsafe { save(core::ptr::addr_of_mut!(AREA[child]) as *mut u64) }
        USED[child].store(true, Ordering::Relaxed);
    }
}

/// The current Linux task's live F/D file, for its signal frame;
/// `None` when it has not used the file (riscv64 only).
pub fn frame_save() -> Option<[u64; 33]> {
    if !azos_limits::PERSONALITY_LINUX || !cfg!(all(target_arch = "riscv64", target_os = "none")) {
        return None;
    }
    let idx = crate::scheduler::current_slot()?;
    if !USED[idx].load(Ordering::Relaxed) {
        return None;
    }
    let mut a = [0u64; 33];
    // SAFETY: the current task's live file (it is loaded on every switch to
    // a slot that uses it), copied out.
    unsafe { save(a.as_mut_ptr()) }
    Some(a)
}

/// `rt_sigreturn` puts back the F/D file a signal frame saved, for a
/// task that uses the file (riscv64 only; anything else is ignored).
pub fn frame_load(a: &[u64; 33]) {
    if !azos_limits::PERSONALITY_LINUX || !cfg!(all(target_arch = "riscv64", target_os = "none")) {
        return;
    }
    let Some(idx) = crate::scheduler::current_slot() else { return };
    if USED[idx].load(Ordering::Relaxed) {
        // SAFETY: the current task's live file, replaced in place; the next
        // switch away saves it as usual.
        unsafe { load(a.as_ptr()) }
    }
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
    if let Some(me) = crate::scheduler::current_slot() {
        USED[me].store(false, Ordering::Relaxed);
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

#[cfg(all(target_arch = "riscv64", target_os = "none"))]
unsafe fn save(a: *mut u64) {
    unsafe {
        core::arch::asm!(
        ".option push",
        ".option arch, +d",
        "csrr {t}, sstatus",
        "li {m}, 0x6000",
        "or {u}, {t}, {m}",
        "csrw sstatus, {u}",
        "fsd f0, 0({a})",
        "fsd f1, 8({a})",
        "fsd f2, 16({a})",
        "fsd f3, 24({a})",
        "fsd f4, 32({a})",
        "fsd f5, 40({a})",
        "fsd f6, 48({a})",
        "fsd f7, 56({a})",
        "fsd f8, 64({a})",
        "fsd f9, 72({a})",
        "fsd f10, 80({a})",
        "fsd f11, 88({a})",
        "fsd f12, 96({a})",
        "fsd f13, 104({a})",
        "fsd f14, 112({a})",
        "fsd f15, 120({a})",
        "fsd f16, 128({a})",
        "fsd f17, 136({a})",
        "fsd f18, 144({a})",
        "fsd f19, 152({a})",
        "fsd f20, 160({a})",
        "fsd f21, 168({a})",
        "fsd f22, 176({a})",
        "fsd f23, 184({a})",
        "fsd f24, 192({a})",
        "fsd f25, 200({a})",
        "fsd f26, 208({a})",
        "fsd f27, 216({a})",
        "fsd f28, 224({a})",
        "fsd f29, 232({a})",
        "fsd f30, 240({a})",
        "fsd f31, 248({a})",
        "frcsr {u}",
        "sd {u}, 256({a})",
        "csrw sstatus, {t}",
        ".option pop",
        a = in(reg) a, t = out(reg) _, m = out(reg) _, u = out(reg) _,
        );
    }
}

#[cfg(all(target_arch = "riscv64", target_os = "none"))]
unsafe fn load(a: *const u64) {
    unsafe {
        core::arch::asm!(
        ".option push",
        ".option arch, +d",
        "csrr {t}, sstatus",
        "li {m}, 0x6000",
        "or {u}, {t}, {m}",
        "csrw sstatus, {u}",
        "fld f0, 0({a})",
        "fld f1, 8({a})",
        "fld f2, 16({a})",
        "fld f3, 24({a})",
        "fld f4, 32({a})",
        "fld f5, 40({a})",
        "fld f6, 48({a})",
        "fld f7, 56({a})",
        "fld f8, 64({a})",
        "fld f9, 72({a})",
        "fld f10, 80({a})",
        "fld f11, 88({a})",
        "fld f12, 96({a})",
        "fld f13, 104({a})",
        "fld f14, 112({a})",
        "fld f15, 120({a})",
        "fld f16, 128({a})",
        "fld f17, 136({a})",
        "fld f18, 144({a})",
        "fld f19, 152({a})",
        "fld f20, 160({a})",
        "fld f21, 168({a})",
        "fld f22, 176({a})",
        "fld f23, 184({a})",
        "fld f24, 192({a})",
        "fld f25, 200({a})",
        "fld f26, 208({a})",
        "fld f27, 216({a})",
        "fld f28, 224({a})",
        "fld f29, 232({a})",
        "fld f30, 240({a})",
        "fld f31, 248({a})",
        "ld {u}, 256({a})",
        "fscsr {u}",
        "csrw sstatus, {t}",
        ".option pop",
        a = in(reg) a, t = out(reg) _, m = out(reg) _, u = out(reg) _,
        );
    }
}

#[cfg(all(target_arch = "riscv64", target_os = "none"))]
unsafe fn zero() {
    unsafe {
        core::arch::asm!(
        ".option push",
        ".option arch, +d",
        "csrr {t}, sstatus",
        "li {m}, 0x6000",
        "or {u}, {t}, {m}",
        "csrw sstatus, {u}",
        "fmv.d.x f0, zero",
        "fmv.d.x f1, zero",
        "fmv.d.x f2, zero",
        "fmv.d.x f3, zero",
        "fmv.d.x f4, zero",
        "fmv.d.x f5, zero",
        "fmv.d.x f6, zero",
        "fmv.d.x f7, zero",
        "fmv.d.x f8, zero",
        "fmv.d.x f9, zero",
        "fmv.d.x f10, zero",
        "fmv.d.x f11, zero",
        "fmv.d.x f12, zero",
        "fmv.d.x f13, zero",
        "fmv.d.x f14, zero",
        "fmv.d.x f15, zero",
        "fmv.d.x f16, zero",
        "fmv.d.x f17, zero",
        "fmv.d.x f18, zero",
        "fmv.d.x f19, zero",
        "fmv.d.x f20, zero",
        "fmv.d.x f21, zero",
        "fmv.d.x f22, zero",
        "fmv.d.x f23, zero",
        "fmv.d.x f24, zero",
        "fmv.d.x f25, zero",
        "fmv.d.x f26, zero",
        "fmv.d.x f27, zero",
        "fmv.d.x f28, zero",
        "fmv.d.x f29, zero",
        "fmv.d.x f30, zero",
        "fmv.d.x f31, zero",
        "fscsr zero",
        "csrw sstatus, {t}",
        ".option pop",
        t = out(reg) _, m = out(reg) _, u = out(reg) _,
        );
    }
}

#[cfg(not(all(target_arch = "riscv64", target_os = "none")))]
unsafe fn save(_a: *mut u64) {}
#[cfg(not(all(target_arch = "riscv64", target_os = "none")))]
unsafe fn load(_a: *const u64) {}
#[cfg(not(all(target_arch = "riscv64", target_os = "none")))]
unsafe fn zero() {}
