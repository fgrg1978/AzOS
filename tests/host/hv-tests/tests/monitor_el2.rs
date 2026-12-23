// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The EL2 set-up of a core (`mmu.rs`): what holds on it before EL1 runs there, the first time and every other.

mod monitor;
use monitor::{record, state, PES_UP};

use azos_hyp_api::*;
use monitor::boot::*;
use monitor::{mmu, ops, s2, MAX_PES, STACK_SIZE};
use std::sync::atomic::Ordering;

/// `HCR_EL2` with stage 2 on: EL1 is AArch64 and owns its pointer authentication, and its SMCs trap.
const HCR: u64 = 1 << 41 | 1 << 40 | 1 << 31 | 1 << 19 | ops::HCR_VM;

/// The core's vectors, EL1's grant, `HCR_EL2` and the stage-2 root.
fn core() -> (bool, bool, u64, u64) {
    ops::with(|m| (m.vectors, m.granted, m.hcr, m.vttbr))
}

/// A core comes up, or back, through the secondary entry.
fn power_on(slot: u64) {
    ops::with(|m| {
        m.mpidr = 0x8000_0000 | slot;
        (m.vectors, m.granted, m.hcr, m.vttbr, m.hcrx_cleared) = (false, false, 0, 0, false);
    });
    // SAFETY: the core this machine is now.
    unsafe { mmu::hyp_el2_init(slot, 0) };
}

/// **Canaries** `hyp-tsc-off-canary`: a core's SMCs reach firmware. `hyp-secondary-s2-canary`: a second core runs EL1 with stage 2 off.
/// `hyp-no-secondary-init-canary`: it runs EL1 with nothing set up.
#[test]
fn every_core_comes_up_confined() {
    assert!(std::panic::catch_unwind(s2::attach_host_s2).is_err(), "a second core before there is a map is parked");
    start();
    assert!(holds(INV_EL2_MMU | INV_HOST_S2 | INV_PSCI) && violations().is_empty());
    let root = s2::host_s2().unwrap().1;
    assert_eq!(core(), (true, true, HCR, root));
    assert_eq!(PES_UP.load(Ordering::Relaxed), 1);

    for _ in 0..2 {
        power_on(1);
        assert_eq!(core(), (true, true, HCR, root));
        assert!(ops::with(|m| m.hcrx_cleared));
        assert_eq!(PES_UP.load(Ordering::Relaxed), 2, "a core that comes back is the same core");
    }
    assert_eq!(lock_image(), DENIED, "a core came up before the lock");

    assert_eq!(size_of::<mmu::Stacks>(), MAX_PES * STACK_SIZE);
    assert_eq!(align_of::<mmu::Stacks>() % 16, 0, "every stack top is a legal SP");
}
