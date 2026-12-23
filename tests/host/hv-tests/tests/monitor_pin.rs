// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The pin (`pin.rs`): which writes of EL1's translation registers reach the CPU.

mod monitor;
use monitor::{record, state, PES_UP};

use azos_hyp_api::*;
use monitor::boot::*;
use monitor::sysreg::{Reg, HCR_TVM, HFGWTR_PIN};
use monitor::{ops, pin};

/// `ESR_EL2` of `MSR <CRn = 2, op2>, x1`, or the `MRS`.
fn esr(op2: u64, read: u64) -> u64 {
    0x18 << 26 | 1 << 25 | 3 << 20 | op2 << 17 | 2 << 10 | 1 << 5 | read
}
const TTBR0: u64 = 0;
const TCR_EL1: u64 = 2;

fn kinds() -> Vec<u32> {
    violations().iter().map(|v| v.kind).collect()
}

/// **Canary** `hyp-pin-off-canary`: the call answers and nothing is trapped.
#[test]
fn pinned_core_keeps_its_walk() {
    ops::with(|m| m.mmfr3 = 1); // FEAT_TCRX
    start();
    ops::with(|m| assert!(m.hcrx_cleared && m.tcr2_cleared && m.hfgwtr & HFGWTR_PIN == 0));
    assert_eq!(pin::pin(), (DENIED, 0, 0), "not before the image lock");
    assert_eq!(lock_image(), OK);
    assert_eq!(pin::pin(), (OK, PIN_FGT, 1));
    assert_eq!(ops::with(|m| (m.hfgwtr & HFGWTR_PIN, m.hcr & HCR_TVM)), (HFGWTR_PIN, 0));
    assert!(holds(INV_PINNED) && pin::this_pe_pinned());

    pin::trap(regs(&[0, 0x55]).as_mut_ptr(), esr(TCR_EL1, 0));
    pin::trap(regs(&[0, 0x66]).as_mut_ptr(), esr(TTBR0, 0));
    pin::trap(regs(&[0, 0x77]).as_mut_ptr(), esr(TTBR0, 1));
    assert_eq!(ops::with(|m| m.el1_writes.clone()), [(Reg::Ttbr0, 0x66)], "the user half switches, the walk does not");
    assert_eq!(ops::with(|m| m.elr), 12, "each is stepped over");
    assert_eq!(kinds(), [Kind::SysregRefused as u32, Kind::UnexpectedTrap as u32]);
    assert_eq!(violations()[0].aux, 0x55);

    pin::unpin_this_pe();
    assert!(!pin::this_pe_pinned());
    // A core without FEAT_FGT traps every translation register.
    ops::with(|m| m.mmfr0 = u64::from(ops::PARANGE));
    assert_eq!(pin::pin(), (OK, PIN_TVM, 1));
    assert_eq!(ops::with(|m| m.hcr & HCR_TVM), HCR_TVM);
}
