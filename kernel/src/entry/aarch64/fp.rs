// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Resting `CPACR_EL1.FPEN` is `0b01` (EL0 traps, EC `0x07`). `0b11` iff `AARCH64_FP_LIVE[hart] != 0`. A foreign TID starts from zeroes, and the registers are zeroed at the switch (LazyFP).

#![cfg(target_arch = "aarch64")]

use core::sync::atomic::{AtomicUsize, Ordering};

use azos_arch::user_fp::{read_cpacr, write_cpacr, CPACR_EL0_TRAPS, CPACR_NO_TRAP};
use azos_arch::fp::FpState;
use azos_arch::ARCH;
use azos_arch_api::UserFp;
use azos_sched::fp::USER_FP;

/// `CPACR_EL1.ZEN` [17:16]: `0b11` = SVE untrapped at EL0 and EL1.
const CPACR_ZEN: u64 = 0b11 << 16;
/// Gates the vDSO's `HWCAP_A64_SVE`. False until the SVE state is saved.
pub const EL0_SVE_UNTRAPPED: bool = CPACR_NO_TRAP & CPACR_ZEN == CPACR_ZEN;

pub static FIRST_USE_TRAPS: AtomicUsize = AtomicUsize::new(0);

pub fn set_resting_state() -> u64 {
    write_cpacr(CPACR_EL0_TRAPS);
    unsafe { core::arch::asm!("isb", options(nomem, nostack, preserves_flags)) };
    read_cpacr()
}

struct IrqMask(u64);
impl IrqMask {
    #[inline(always)]
    fn new() -> Self {
        let daif: u64;
        unsafe {
            // No `nomem`: the FP work this guard covers must stay inside the masked window.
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

fn current() -> Option<(usize, u32)> {
    let tid = azos_sched::current_task_tid();
    Some((azos_sched::idx_for_tid(tid)?, tid))
}

#[inline(always)]
fn hart() -> usize {
    azos_sched::smp::current_cpu_id()
}

pub fn first_use() -> bool {
    // SAFETY: IRQs masked, the task running on this hart.
    let ok = unsafe { USER_FP.make_live(&ARCH, hart(), current(), 0) };
    if ok {
        FIRST_USE_TRAPS.fetch_add(1, Ordering::Relaxed);
    }
    ok
}

/// Saves a live user state first and puts EL0 back to trapping, so the kernel's values never reach ring 3.
pub fn with_kernel_simd<R>(f: impl FnOnce() -> R) -> R {
    let _m = IrqMask::new();
    // SAFETY: IRQs masked.
    unsafe { USER_FP.release(&ARCH, hart(), true) };
    let r = f();
    ARCH.fp_scrub();
    r
}

/// The syscall arm runs with IRQs enabled, so this masks them across the live check and the read.
pub fn snapshot_current() -> FpState {
    let _m = IrqMask::new();
    let mut out = <azos_arch::ArchImpl as UserFp>::ZERO_STATE;
    // SAFETY: IRQs masked.
    unsafe { USER_FP.snapshot(&ARCH, hart(), current(), false, &mut out) };
    out
}

#[cfg(feature = "personality-linux")]
pub fn snapshot_current_if_used() -> Option<FpState> {
    let _m = IrqMask::new();
    let mut out = <azos_arch::ArchImpl as UserFp>::ZERO_STATE;
    // SAFETY: IRQs masked.
    unsafe { USER_FP.snapshot(&ARCH, hart(), current(), true, &mut out) }.then_some(out)
}

pub fn discard_current() {
    let _m = IrqMask::new();
    // SAFETY: IRQs masked.
    unsafe { USER_FP.discard(&ARCH, hart(), current()) };
}

/// Saves the snapshot. Does not load the registers: a load would leave EL0 FP trapped and an untagged area, so the first trap would replace the parent state with zeroes.
pub fn adopt(state: &FpState) {
    let _m = IrqMask::new();
    // SAFETY: IRQs masked.
    unsafe { USER_FP.adopt(&ARCH, hart(), current(), state) };
}
