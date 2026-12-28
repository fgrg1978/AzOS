// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! x86_64 `cpu::msr_writable_outside` and `cpu::user_gs_base_word`: what code outside the arch crate may write.
//! Mutants `x86-msr-list-open`, `x86-msr-bank-ctl`, `x86-user-gs-unchecked`.

use crate::cpu::{msr_writable_outside, user_gs_base_word, IA32_KERNEL_GS_BASE};

#[test]
fn outside_writes_reach_performance_requests_and_bank_words_only() {
    let performance = [0x770, 0x774, 0xC001_02B1, 0xC001_02B3];
    let banks = [0x17A, 0x401, 0x402, 0x403, 0x405, 0x47F];
    for msr in performance.into_iter().chain(banks) {
        assert!(msr_writable_outside(msr), "{msr:#x} is a listed write");
    }
    let authority = [
        0xC000_0080, 0xC000_0081, 0xC000_0082, 0xC000_0083, 0xC000_0084, 0xC000_0100, 0xC000_0101, IA32_KERNEL_GS_BASE,
        0xC000_0103, 0x1B, 0x48, 0x174, 0x175, 0x176, 0x1A0, 0x277, 0x6A2, 0x6A4, 0x6E1, 0x802, 0x830, 0x771, 0xC001_02B0,
    ];
    let bank_control = [0x400, 0x404, 0x47C, 0x480, 0x17B, 0x4D0];
    for msr in authority.into_iter().chain(bank_control) {
        assert!(!msr_writable_outside(msr), "{msr:#x} must stay inside the arch crate");
    }
}

#[test]
fn a_user_gs_base_is_a_canonical_user_address_or_zero() {
    assert_eq!(user_gs_base_word(0x7FFF_F000), 0x7FFF_F000);
    assert_eq!(user_gs_base_word((1 << 47) - 1), (1 << 47) - 1);
    for bad in [1 << 47, 0xFFFF_8000_0000_0000, 0xFFFF_FFFF_FFFF_F000, 0x0001_0000_0000_0000] {
        assert_eq!(user_gs_base_word(bad), 0, "{bad:#x}");
    }
}
