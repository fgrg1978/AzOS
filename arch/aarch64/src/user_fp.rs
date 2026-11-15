// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! [`UserFp`] for aarch64: user FP/SIMD state moves lazily. `CPACR_EL1.FPEN`
//! is `0b01` as a hart rests (EL1 may use FP for the save and load below,
//! EL0 traps on its first FP instruction) and `0b11` while the registers hold
//! the running task's state. `context_switch.S` reads [`AARCH64_FP_LIVE`] to
//! save a live state before it releases the outgoing slot, and zeroes the
//! registers after it: EL0 only traps, and a core that speculates past the
//! trap could read the previous task's values (LazyFP).
//!
//! The kernel is soft-float: nothing but `fp::save_fp_state`/`restore_fp_state`
//! and the switch asm names a V register
//! (`tools/lint/aarch64_fp_free_check.sh`).

use core::sync::atomic::{AtomicUsize, Ordering};

use crate::api_impl::Aarch64;
use crate::fp::{restore_fp_state, save_fp_state, zero_fp_state, FpState};
use azos_arch_api::lazy_fp::Area;
use azos_arch_api::{FpFirstUse, UserFp};

// `context_switch.S` stores through the area's address with the
// `save_fp_state` layout at offset 0.
const _: () = assert!(core::mem::offset_of!(Area<FpState>, state) == 0);
const _: () = assert!(core::mem::size_of::<Area<FpState>>() % 16 == 0);

/// Per hart: the address of the save area whose user FP state is in this
/// hart's V registers with EL0 FP enabled, or 0. Written with IRQs masked;
/// read and cleared by `context_switch.S`, indexed by `TPIDR_EL1` (the hart
/// id `boot.S` publishes and range-checks against `NR_CPUS`).
#[unsafe(no_mangle)]
pub static AARCH64_FP_LIVE: [AtomicUsize; azos_percpu::NR_CPUS] =
    [const { AtomicUsize::new(0) }; azos_percpu::NR_CPUS];

/// `CPACR_EL1.FPEN` (bits [21:20]): EL0 traps, EL1 does not.
pub const CPACR_EL0_TRAPS: u64 = 0b01 << 20;
/// `CPACR_EL1.FPEN`: neither traps.
pub const CPACR_NO_TRAP: u64 = 0b11 << 20;

/// No `isb`: EL1 is not trapped in either state, and `eret` to EL0 is a
/// context synchronization event.
#[inline(always)]
pub fn write_cpacr(v: u64) {
    // SAFETY: CPACR_EL1 at EL1; the value is one of the two above.
    unsafe { core::arch::asm!("msr CPACR_EL1, {0}", in(reg) v, options(nomem, nostack, preserves_flags)) };
}

#[inline(always)]
pub fn read_cpacr() -> u64 {
    let v: u64;
    // SAFETY: CPACR_EL1 at EL1.
    unsafe { core::arch::asm!("mrs {0}, CPACR_EL1", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

impl UserFp for Aarch64 {
    type State = FpState;
    const ZERO_STATE: FpState = FpState::zero();
    const FIRST_USE: FpFirstUse = FpFirstUse::Trap;

    #[inline]
    fn fp_init(&self, s: &mut FpState) {
        *s = FpState::zero();
    }
    #[inline]
    unsafe fn fp_save(&self, s: *mut FpState) {
        unsafe { save_fp_state(&mut *s) }
    }
    #[inline]
    unsafe fn fp_load(&self, s: *const FpState) {
        unsafe { restore_fp_state(&*s) }
    }
    #[inline]
    fn fp_live(&self, cpu: usize) -> usize {
        AARCH64_FP_LIVE.get(cpu).map_or(0, |w| w.load(Ordering::Relaxed))
    }
    #[inline]
    fn fp_set_live(&self, cpu: usize, area: usize) {
        if let Some(w) = AARCH64_FP_LIVE.get(cpu) {
            w.store(area, Ordering::Relaxed);
        }
    }
    #[inline]
    fn fp_user_enable(&self, _frame: usize) {
        write_cpacr(CPACR_NO_TRAP);
    }
    #[inline]
    fn fp_user_disable(&self, _frame: usize) {
        write_cpacr(CPACR_EL0_TRAPS);
    }
    #[inline]
    fn fp_scrub(&self) {
        zero_fp_state();
    }
    /// No hardware dirty bit: a live state is always saved.
    #[inline]
    fn fp_dirty(&self, _frame: usize) -> bool {
        true
    }
    #[inline]
    fn fp_without_task(&self) -> bool {
        false
    }
}
