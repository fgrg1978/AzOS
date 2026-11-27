// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `MSR_TEST_CTRL` bit 29 makes a cross-line locked atomic raise #AC instead of a bus lock.
//! The MSR is touched only after CPUID says IA32_CORE_CAPABILITIES and that MSR's bit 5 is set. Otherwise a missing MSR is a #GP. It is per core.

use core::sync::atomic::{AtomicBool, Ordering};

use crate::cpu::features::{
    detect, split_lock_supported, test_ctrl_with_split_lock, MSR_IA32_CORE_CAPABILITIES,
    MSR_TEST_CTRL, TEST_CTRL_SPLIT_LOCK_DETECT,
};
use crate::cpu::{rdmsr, wrmsr};

/// Set once by the boot CPU: detection is allowed (policy) and present (probe).
static WANTED: AtomicBool = AtomicBool::new(false);

/// The only read of IA32_CORE_CAPABILITIES, and only after its CPUID bit.
pub fn probe() -> bool {
    let cpuid_bit = detect().core_capabilities;
    split_lock_supported(cpuid_bit, if cpuid_bit { rdmsr(MSR_IA32_CORE_CAPABILITIES) } else { 0 })
}

pub fn set_wanted(on: bool) {
    WANTED.store(on, Ordering::Release);
}

pub fn wanted() -> bool {
    WANTED.load(Ordering::Acquire)
}

pub fn enable_this_cpu() -> bool {
    if !wanted() {
        return false;
    }
    wrmsr(MSR_TEST_CTRL, test_ctrl_with_split_lock(rdmsr(MSR_TEST_CTRL), true));
    active_this_cpu()
}

/// Turn detection off so the split lock can retry. No MSR touched unless [`wanted`].
pub fn disable_this_cpu() {
    if wanted() {
        wrmsr(MSR_TEST_CTRL, test_ctrl_with_split_lock(rdmsr(MSR_TEST_CTRL), false));
    }
}

pub fn active_this_cpu() -> bool {
    wanted() && rdmsr(MSR_TEST_CTRL) & TEST_CTRL_SPLIT_LOCK_DETECT != 0
}
