// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Canary: `the_layout_is_all_words_in_asm_order`, `a_power_down_state_waits_for_the_resume_entry`.

// Own copy: `idle_deep` asserts the shared module still has no resume entry.
#[expect(dead_code, reason = "the power tests exercise firmware decoding without invoking firmware")]
#[path = "../../../../arch/aarch64/src/firmware.rs"]
mod firmware;

use firmware::*;
use core::mem::{align_of, offset_of, size_of};

const O: PowerStateFormat = PowerStateFormat::Original;
const STANDBY: u32 = 0x0000_0000;
const POWERDOWN: u32 = 0x0001_0033;
const POWERDOWN2: u32 = 0x0001_0044;

fn st(param: Option<u32>, local_timer_stop: bool) -> SuspendState {
    SuspendState { param, local_timer_stop }
}

#[test]
fn the_layout_is_all_words_in_asm_order() {
    assert_eq!(offset_of!(SaveArea, pending), 0);
    assert_eq!(offset_of!(SaveArea, x), 8);
    assert_eq!(offset_of!(SaveArea, lr), 8 + 11 * 8);
    assert_eq!(offset_of!(SaveArea, sp), 8 + 12 * 8);
    assert_eq!(offset_of!(SaveArea, sp_el0), 8 + 13 * 8);
    assert_eq!(offset_of!(SaveArea, ttbr0), 8 + 14 * 8);
    assert_eq!(offset_of!(SaveArea, tpidr_el0), 8 + 15 * 8);
    assert_eq!(offset_of!(SaveArea, tpidrro_el0), 8 + 16 * 8);
    assert_eq!(offset_of!(SaveArea, contextidr), 8 + 17 * 8);
    // 19 words, rounded up to the 16-byte alignment.
    assert_eq!(size_of::<SaveArea>(), 160);
    assert_eq!(align_of::<SaveArea>(), 16);
}

#[test]
fn x19_to_x29_have_a_word_each() {
    assert_eq!(SaveArea::EMPTY.x.len(), 11);
}

#[test]
fn the_stop_calls_are_psci_0_2() {
    assert_eq!(PSCI_CPU_OFF, 0x8400_0002);
    assert_eq!(PSCI_AFFINITY_INFO_64, 0xC400_0004);
    assert_eq!(AFFINITY_ON, 0);
    assert_eq!(AFFINITY_OFF, 1);
    assert!(!psci_has_cpu_off(-1), "PSCI_VERSION itself not implemented");
    assert!(!psci_has_cpu_off(0x0000_0001), "0.1 has no AFFINITY_INFO");
    assert!(psci_has_cpu_off(0x0000_0002));
    assert!(psci_has_cpu_off(0x0001_0000), "1.0");
}

#[test]
fn the_resume_sentinel_is_no_psci_code() {
    for e in [PSCI_OK, PSCI_NOT_SUPPORTED, PSCI_INVALID_PARAMS, PSCI_DENIED, PSCI_ALREADY_ON,
              PSCI_ON_PENDING, PSCI_INTERNAL_FAILURE, PSCI_NOT_PRESENT, PSCI_DISABLED, PSCI_INVALID_ADDRESS] {
        assert_ne!(e as isize, RESUMED);
    }
}

#[test]
fn local_timer_stop_stays_out_either_way() {
    assert_eq!(st(Some(POWERDOWN), true).enterable_with_resume(O), None);
    assert_eq!(st(Some(POWERDOWN), false).enterable_with_resume(O), Some(POWERDOWN));
    // A standby state needs no resume entry, so this path does not offer it.
    assert_eq!(st(Some(STANDBY), false).enterable_with_resume(O), None);
    assert_eq!(st(None, false).enterable_with_resume(O), None);
}

#[test]
fn a_power_down_state_waits_for_the_resume_entry() {
    let l = IdleLadder::EMPTY;
    let states = [
        st(Some(STANDBY), false),
        st(Some(POWERDOWN), false),
        st(Some(POWERDOWN2), true), // timer stops: never
    ];
    assert_eq!(l.install(&states, O), 0b001, "only the standby state is enterable on its own");
    assert_eq!(resume_entry(), None);
    assert_eq!(l.entry(2), Some(STANDBY));
    assert_eq!(l.entry(3), Some(STANDBY));
    assert_eq!(cpu_suspend_powerdown(POWERDOWN), PSCI_NOT_SUPPORTED);

    fn hook(_: usize) {}
    fn prepare(_: usize) {}
    let slots: &'static mut [SaveArea] = Box::leak(Box::new([SaveArea::EMPTY, SaveArea::EMPTY]));
    // SAFETY: the leaked slots are valid for the life of the process and nothing else uses them.
    unsafe { set_resume(0x4020_0000, hook, prepare, slots.as_mut_ptr(), slots.len()) };
    assert_eq!(resume_entry(), Some(0x4020_0000));
    assert_eq!(l.entry(1), Some(STANDBY));
    assert_eq!(l.entry(2), Some(POWERDOWN), "the power-down state is entered now, installed before or after");
    assert_eq!(l.entry(3), Some(POWERDOWN), "depth 3 stops the timer: the deepest usable one below it");
    l.retire(POWERDOWN);
    assert_eq!(l.entry(2), Some(STANDBY), "retired for good");
}

/// Bit `d - 1` is a context-loss depth. StateType is bit 16 originally, bit 30 when extended.
#[test]
fn the_powerdown_mask_names_the_states_that_lose_the_context() {
    let l = IdleLadder::EMPTY;
    assert_eq!(l.powerdown_mask(), 0, "nothing installed");
    let states = [
        st(Some(STANDBY), false),
        st(Some(POWERDOWN), false),
        st(Some(POWERDOWN2), true), // timer stops: not entered, not a context-loss depth
        st(Some(POWERDOWN2), false),
    ];
    assert_eq!(l.install(&states, O), 0b0001);
    assert_eq!(l.powerdown_mask(), 0b1010);
    // Extended format: bit 16 is a StateID bit, so these words are standby states.
    let x = IdleLadder::EMPTY;
    assert_eq!(x.install(&states, PowerStateFormat::Extended), 0b1011);
    assert_eq!(x.powerdown_mask(), 0);
    l.retire(POWERDOWN);
    assert_eq!(l.powerdown_mask(), 0b1000);
}
