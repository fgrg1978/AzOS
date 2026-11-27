// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! User FP/SIMD moves lazily. `CPACR_EL1.FPEN` is `0b01` at rest (EL0 traps) and `0b11` while the V registers hold the task.
//! `context_switch.S` saves [`AARCH64_FP_LIVE`] then zeroes the V registers, so a speculated read cannot see the previous task.

use core::sync::atomic::{AtomicUsize, Ordering};

use crate::api_impl::Aarch64;
use crate::fp::{restore_fp_state, save_fp_state, zero_fp_state, FpState};
use azos_arch_api::lazy_fp::Area;
use azos_arch_api::{FpFirstUse, UserFp};

// `context_switch.S` stores through the area address, so the state sits at offset 0.
const _: () = assert!(core::mem::offset_of!(Area<FpState>, state) == 0);
const _: () = assert!(core::mem::size_of::<Area<FpState>>() % 16 == 0);

/// Per hart: save-area address while EL0 FP is on, or 0. Written with IRQs masked. `context_switch.S` indexes it by `TPIDR_EL1`.
#[unsafe(no_mangle)]
pub static AARCH64_FP_LIVE: [AtomicUsize; azos_percpu::NR_CPUS] =
    [const { AtomicUsize::new(0) }; azos_percpu::NR_CPUS];

pub const CPACR_EL0_TRAPS: u64 = 0b01 << 20;
pub const CPACR_NO_TRAP: u64 = 0b11 << 20;

/// No `isb`: EL1 is not trapped in either state, and `eret` to EL0 is a context synchronization event.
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
    /// No hardware dirty bit, so a live state is always saved.
    #[inline]
    fn fp_dirty(&self, _frame: usize) -> bool {
        true
    }
    #[inline]
    fn fp_without_task(&self) -> bool {
        false
    }
}
