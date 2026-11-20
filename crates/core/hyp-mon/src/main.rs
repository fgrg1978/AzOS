// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Resident EL2 monitor (aarch64, VIRT_SPLIT). Entered from the boot trampoline
//! on every PE before EL1: own stack, stage-1 identity map, host stage-2, and
//! the PSCI/SMC filter, then `eret` to EL1. Never dereferences a kernel VA.
//! Links only `azos_hyp_api` and `azos_crypto`. Position-independent: every
//! address is PC-relative, so the running VA is the PA.
#![no_std]
#![no_main]

use azos_hyp_api::{Kind, Ring, Violation};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

mod arch;
mod state;

use state::HYP;

/// A monitor panic parks every PE: it fails closed.
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        unsafe { core::arch::asm!("wfe", options(nomem, nostack)) };
    }
}

/// Distinct PEs that have completed `_hyp_entry`. `probe` reports it.
pub(crate) static PES_UP: AtomicU32 = AtomicU32::new(0);
/// Bit `slot` is set once that PE has come up.
static PES_SEEN: AtomicU64 = AtomicU64::new(0);

/// Called from `_hyp_entry` once EL2 stage-1 is on, before `eret` to EL1.
/// `primary` is set for the PE that built the shared tables.
#[no_mangle]
pub extern "C" fn hyp_cpu_up(slot: u64, primary: u64) {
    if primary != 0 {
        HYP.init_once();
    }
    // A PE counts once, however many times it comes back through the monitor.
    let bit = 1u64 << (slot & 63);
    if PES_SEEN.fetch_or(bit, Ordering::AcqRel) & bit == 0 {
        PES_UP.fetch_add(1, Ordering::AcqRel);
    }
}

/// Synchronous exception from EL1, or the monitor's own fault. `regs` is
/// x0..x17 saved by the vector stub; x0..x3 may be rewritten. Returns by `eret`
/// to the trapping PC.
#[no_mangle]
pub extern "C" fn hyp_sync_from_el1(regs: *mut u64) {
    arch::sync::handle(regs);
}

pub(crate) fn record(kind: Kind, pe: u32, syndrome: u64, addr: u64, aux: u64) {
    HYP.ring_push(Violation { kind: kind as u32, pe, syndrome, addr, aux });
}

// Keep the ABI ring linked even when this monitor records nothing.
const _: fn() = || {
    let _r: Ring<1> = Ring::new();
};
