// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! EL2 stage-1, and the EL1 grant each PE gets. The identity map is a `const` of 512 × 1 GiB blocks. A 1:1 map ignores the load address, so no PE builds it and nothing atomic runs before the MMU is on.

use super::ptcheck::PeSlots;
use super::{ops, DEVICE_GIBS, MAX_PES, STACK_SIZE};
use crate::state::HYP;
use azos_hyp_api::{INV_EL2_MMU, INV_PSCI};
use core::sync::atomic::{AtomicU64, Ordering};

/// 4 KiB TG0, 39-bit (T0SZ=25), inner WB cacheable + inner-shareable, PS = 40-bit, EL2 RES1 at bits 23 and 31.
pub const TCR_EL2: u64 =
    25 | (1 << 8) | (1 << 10) | (3 << 12) | (0 << 14) | (2 << 16) | (1 << 23) | (1 << 31);

const fn identity() -> [u64; 512] {
    let mut t = [0u64; 512];
    let mut i = 0usize;
    while i < 512 {
        t[i] = azos_hyp_api::identity_block(i as u64, DEVICE_GIBS);
        i += 1;
    }
    t
}

#[repr(align(4096))]
#[allow(dead_code, reason = "the table walker reads it through TTBR0_EL2")]
struct L1([u64; 512]);

#[no_mangle]
static IDENTITY_L1: L1 = L1(identity());

/// Aligned as AAPCS64 wants every SP: an array of bytes alone may start anywhere.
#[repr(C, align(16))]
#[allow(dead_code, reason = "the entry stub takes its address")]
pub struct Stacks([[u8; STACK_SIZE]; MAX_PES]);

/// Entry stub builds each stack top from this symbol.
#[no_mangle]
pub static mut HYP_STACKS: Stacks = Stacks([[0; STACK_SIZE]; MAX_PES]);

/// Slot by full affinity. `keys` is first, because the entry stub reads it. Resume hands the stored context back.
#[no_mangle]
pub(super) static HYP_PE_SLOTS: PeSlots<MAX_PES> = PeSlots::new();

pub fn pe_slots() -> &'static PeSlots<MAX_PES> {
    // SAFETY: that static, `HYP_PE_SLOTS`.
    unsafe { &*(ops::pe_slots() as *const PeSlots<MAX_PES>) }
}

static PES_SEEN: AtomicU64 = AtomicU64::new(0);

/// A PE counts once, however many times it comes back through the monitor.
fn cpu_up(slot: u64, primary: bool) {
    if primary {
        HYP.init_once();
    }
    let bit = 1u64 << (slot & 63);
    if PES_SEEN.fetch_or(bit, Ordering::AcqRel) & bit == 0 {
        crate::PES_UP.fetch_add(1, Ordering::AcqRel);
    }
}

/// `primary` is set only on the boot PE's first entry. A return from power-down enters as a secondary, boot PE included.
/// # Safety
/// Called on every entry of a PE, from the entry stub, at EL2 with the MMU on.
#[no_mangle]
pub unsafe extern "C" fn hyp_el2_init(slot: u64, primary: u64) {
    let primary = primary != 0;

    if cfg!(feature = "hyp-no-secondary-init-canary") && !primary {
        // Canary `hyp-no-secondary-init-canary`: a secondary returns before init finishes, so `probe` sees fewer PEs.
        return;
    }

    ops::set_vectors();
    // HCR_EL2: EL1 is AArch64, pointer auth is usable at EL1, and TSC traps every SMC. Stage-2 adds VM. The `hyp-tsc-off-canary` drops TSC, so SMCs pass through.
    let tsc: u64 = if cfg!(feature = "hyp-tsc-off-canary") { 0 } else { 1 << 19 };
    ops::write_hcr((1u64 << 31) | (1u64 << 41) | (1u64 << 40) | tsc | ops::host_ata());
    ops::grant_el1();
    // Stage-2 belongs to the PE. Each one takes the live map before EL1 runs there.
    if !primary {
        super::s2::attach_host_s2();
    }
    super::pin::init_pe();

    if primary {
        if !cfg!(feature = "hyp-mmu-off-canary") {
            HYP.set_invariant(INV_EL2_MMU);
        }
        if !cfg!(feature = "hyp-tsc-off-canary") {
            HYP.set_invariant(INV_PSCI);
        }
        // Permissive host stage-2, with the monitor image left a hole.
        let (hole, len, top) = super::s2_hole();
        unsafe { super::s2::build_and_enable(hole, len, top) };
    }

    cpu_up(slot, primary);
}
