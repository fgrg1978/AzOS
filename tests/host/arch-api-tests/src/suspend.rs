// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! SYSTEM_SUSPEND resumes with the MMU off, so "available" without a resume entry never returns.

use crate::aarch64_firmware::*;
use std::cell::Cell;

#[test]
fn the_function_id_is_the_64_bit_system_suspend() {
    assert_eq!(PSCI_SYSTEM_SUSPEND_64, 0xC400_000E);
    // SMC64 fast call, same family as CPU_ON_64.
    assert_eq!(PSCI_SYSTEM_SUSPEND_64 >> 24, PSCI_CPU_ON_64 >> 24);
}

#[test]
fn the_firmware_answers_first() {
    let never = || -> i32 { panic!("PSCI_FEATURES does not exist before 1.0") };
    let entry = Some(0x4008_0000);
    use SystemSuspendMissing::Firmware;
    assert_eq!(system_suspend_available(-1, never, entry), Err(Firmware(-1)), "PSCI_VERSION not implemented");
    assert_eq!(system_suspend_available(0x0000_0002, never, entry), Err(Firmware(PSCI_NOT_SUPPORTED)), "0.2 has no SYSTEM_SUSPEND");
    assert_eq!(system_suspend_available(0x0001_0000, || PSCI_NOT_SUPPORTED, entry), Err(Firmware(PSCI_NOT_SUPPORTED)));
    assert_eq!(system_suspend_available(0x0001_0001, || PSCI_INVALID_PARAMS, entry), Err(Firmware(PSCI_INVALID_PARAMS)));
    assert_eq!(system_suspend_available(0x0001_0001, || PSCI_NOT_SUPPORTED, None), Err(Firmware(PSCI_NOT_SUPPORTED)));
}

#[test]
fn a_firmware_that_has_it_still_needs_the_kernels_entry() {
    use SystemSuspendMissing::ResumeEntry;
    assert_eq!(system_suspend_available(0x0001_0001, || 0, None), Err(ResumeEntry));
    assert_eq!(system_suspend_available(0x0001_0001, || 0, Some(0x4008_0000)), Ok(()));
    // A flags word (here 1) still means the call exists.
    assert_eq!(system_suspend_available(0x0001_0000, || 1, Some(1)), Ok(()));
}

#[test]
fn features_is_asked_once_and_only_from_1_0() {
    let asked = Cell::new(0);
    let _ = system_suspend_available(0x0001_0001, || { asked.set(asked.get() + 1); 0 }, Some(1));
    assert_eq!(asked.get(), 1);
    let _ = system_suspend_available(0x0000_0002, || { asked.set(asked.get() + 1); 0 }, Some(1));
    assert_eq!(asked.get(), 1, "PSCI 0.2 is refused without asking");
}

#[test]
fn the_kernel_names_no_entry_it_does_not_have() {
    assert_eq!(RESUME_ENTRY, None);
    assert_eq!(
        system_suspend_available(0x0001_0001, || 0, RESUME_ENTRY),
        Err(SystemSuspendMissing::ResumeEntry),
    );
}

#[test]
fn a_return_from_the_call_is_never_a_sleep() {
    // A return is a refusal. 0 is Slept only for CPU_SUSPEND; this path never sees it.
    for code in [PSCI_NOT_SUPPORTED, PSCI_INVALID_PARAMS, PSCI_DENIED, PSCI_INVALID_ADDRESS, PSCI_INTERNAL_FAILURE] {
        assert_ne!(classify_suspend(code), SuspendOutcome::Slept, "{code}");
    }
}
