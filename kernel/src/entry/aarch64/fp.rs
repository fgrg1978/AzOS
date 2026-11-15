// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Lazy user FP/SIMD state on aarch64: the trap arm, the boot's resting state
//! and the fork/exec hooks, over the state machine every ISA shares
//! (`azos_arch_api::lazy_fp`) and this ISA's primitives
//! (`arch/aarch64/src/user_fp.rs`, which also holds `AARCH64_FP_LIVE`).
//!
//! The kernel is built for `aarch64-unknown-none-softfloat` and never holds
//! a value in V0-V31/FPSR/FPCR (`tools/lint/aarch64_fp_free_check.sh` proves it
//! on the linked ELF). So the trap path does not save or restore the user's
//! FP registers at all; they stay in the hardware across every syscall and
//! interrupt, and move only when a different task needs them:
//!
//! * `CPACR_EL1.FPEN = 0b01` is this hart's resting state: EL1 may use FP
//!   (the save/restore below runs at EL1), EL0 traps with ESR EC `0x07`.
//! * [`first_use`] (the EC `0x07` arm of `aarch64_trap_entry`) loads the
//!   current task's saved state — zeroes for a task that never used FP —
//!   records the task's save area in `AARCH64_FP_LIVE` for this hart, and
//!   sets `FPEN = 0b11`. The faulting instruction re-executes on `eret`.
//! * `context_switch` (`asm/context_switch.S`) reads `AARCH64_FP_LIVE` for
//!   this hart before anything else: if a user state is live it is saved
//!   into that area (not saved at all when the outgoing slot was already
//!   freed), the registers are zeroed (EL0 only traps on the next FP
//!   instruction, and a core that speculates past the trap could read the
//!   previous task's values: LazyFP), the entry is cleared and `FPEN` goes
//!   back to `0b01`.
//!
//! A task that never executes an FP instruction never takes the trap and
//! never has anything saved. Invariant, per hart: `FPEN == 0b11` if and
//! only if `AARCH64_FP_LIVE[hart] != 0`, and then the hardware registers
//! belong to the task whose area that is, which is the task running here.
//!
//! Areas are indexed by the task's slot in `TASKS[]` and tagged with its
//! TID. A slot reused by a new task (new TID) finds a foreign tag on its
//! first use and starts from zeroed registers, so no FP state crosses from a
//! dead task to a new one. TIDs repeat only after a 2^32 wrap
//! (`crates/core/sched/src/scheduler/`, `NEXT_TID`).

#![cfg(target_arch = "aarch64")]

use core::sync::atomic::{AtomicUsize, Ordering};

use azos_arch::user_fp::{read_cpacr, write_cpacr, CPACR_EL0_TRAPS, CPACR_NO_TRAP};
use azos_arch::fp::FpState;
use azos_arch::ARCH;
use azos_arch_api::UserFp;
use azos_sched::fp::USER_FP;

/// `CPACR_EL1.ZEN` [17:16]: `0b11` = SVE untrapped at EL0 and EL1.
const CPACR_ZEN: u64 = 0b11 << 16;
/// Whether ring 3 runs with SVE untrapped (ZEN in the value EL0 FP gets):
/// gates the vDSO's `HWCAP_A64_SVE`. False until the SVE state is saved.
pub const EL0_SVE_UNTRAPPED: bool = CPACR_NO_TRAP & CPACR_ZEN == CPACR_ZEN;

/// Number of EC 0x07 traps taken from EL0 (first FP use after a switch-in).
pub static FIRST_USE_TRAPS: AtomicUsize = AtomicUsize::new(0);

/// Boot, on every hart, after the last `CPACR_EL1` writer that grants EL0
/// FP (`mmu::setup::enable_identity_map`/`enable_kernel_map`): enter the
/// resting state. Returns the read-back value for the boot report.
pub fn set_resting_state() -> u64 {
    write_cpacr(CPACR_EL0_TRAPS);
    unsafe { core::arch::asm!("isb", options(nomem, nostack, preserves_flags)) };
    read_cpacr()
}

/// Masks IRQs for its lifetime, restoring the previous DAIF on drop.
struct IrqMask(u64);
impl IrqMask {
    #[inline(always)]
    fn new() -> Self {
        let daif: u64;
        unsafe {
            // Compiler barriers both ways (no `nomem`): the FP state work
            // this guard covers must stay inside the masked window.
            core::arch::asm!("mrs {0}, DAIF", "msr DAIFSet, #0x2", out(reg) daif,
                options(nostack, preserves_flags));
        }
        IrqMask(daif)
    }
}
impl Drop for IrqMask {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { core::arch::asm!("msr DAIF, {0}", in(reg) self.0, options(nostack, preserves_flags)) };
    }
}

/// The current task's slot and TID, or `None` for "no current task".
fn current() -> Option<(usize, u32)> {
    let tid = azos_sched::current_task_tid();
    Some((azos_sched::idx_for_tid(tid)?, tid))
}

#[inline(always)]
fn hart() -> usize {
    azos_sched::smp::current_cpu_id()
}

/// EC 0x07 from EL0. Caller runs with IRQs masked (the trap arm never
/// unmasks). Returns `false` if there is no current task to charge the state
/// to: the caller treats that trap as unhandled.
pub fn first_use() -> bool {
    // SAFETY: IRQs masked, the task running on this hart.
    let ok = unsafe { USER_FP.make_live(&ARCH, hart(), current(), 0) };
    if ok {
        FIRST_USE_TRAPS.fetch_add(1, Ordering::Relaxed);
    }
    ok
}

/// Run `f` with the SIMD registers free for kernel use (the SHA-256
/// Cryptographic Extension path, `azos_arch::ext::sha2_ce`). IRQs are masked
/// for the call. A user state live on this hart is saved into its area first
/// and EL0 FP goes back to trapping, so that task's next FP instruction
/// reloads it ([`first_use`]): the kernel's values never reach ring 3 (they are zeroed before EL0 can
/// speculate on them), and the user's never get lost. Keep `f` short; the caller bounds its work.
pub fn with_kernel_simd<R>(f: impl FnOnce() -> R) -> R {
    let _m = IrqMask::new();
    // SAFETY: IRQs masked.
    unsafe { USER_FP.release(&ARCH, hart(), true) };
    let r = f();
    ARCH.fp_scrub();
    r
}

/// `fork()`: the calling task's current user FP state, for the child.
/// Masks IRQs itself: the syscall arm runs with IRQs enabled, and a
/// switch between "is it live here" and the register read would read another
/// task's registers (or none) on another hart.
pub fn snapshot_current() -> FpState {
    let _m = IrqMask::new();
    let mut out = <azos_arch::ArchImpl as UserFp>::ZERO_STATE;
    // SAFETY: IRQs masked.
    unsafe { USER_FP.snapshot(&ARCH, hart(), current(), false, &mut out) };
    out
}

/// [`snapshot_current`], or `None` when the
/// current task has no FP state at all (never used the file since its exec).
#[cfg(feature = "personality-linux")]
pub fn snapshot_current_if_used() -> Option<FpState> {
    let _m = IrqMask::new();
    let mut out = <azos_arch::ArchImpl as UserFp>::ZERO_STATE;
    // SAFETY: IRQs masked.
    unsafe { USER_FP.snapshot(&ARCH, hart(), current(), true, &mut out) }.then_some(out)
}

/// `exec`: the new image starts with zeroed FP state. Drops the live state
/// (without saving it) and the area's tag.
pub fn discard_current() {
    let _m = IrqMask::new();
    // SAFETY: IRQs masked.
    unsafe { USER_FP.discard(&ARCH, hart(), current()) };
}

/// Fork child, on its own kernel stack before its first return to EL0
/// (`aarch64_enter_user_forked`): install the parent's snapshot as this
/// task's saved state. Nothing is loaded into the registers; the child's
/// first FP instruction traps and loads it, like any task switched in.
/// Loading the registers directly instead would leave the child running
/// with EL0 FP trapped and an untagged save area, so that first trap would
/// replace the parent's state with zeroes.
pub fn adopt(state: &FpState) {
    let _m = IrqMask::new();
    // SAFETY: IRQs masked.
    unsafe { USER_FP.adopt(&ARCH, hart(), current(), state) };
}
