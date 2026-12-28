// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! aarch64's answers to the checks, under the names the other ISAs give theirs.

#![cfg(target_arch = "aarch64")]

use azos_libsys as sys;

impl crate::Isa {
    /// Where the return from the vDSO entry sits in the callee-saved registers of `SysAbiRec`:
    /// `x30` is not among the registers the probe compares.
    pub(crate) const LINK_SLOT: usize = usize::MAX;

    /// The CPU checks that an indirect branch of this program lands on a pad.
    pub(crate) fn landing_pads() -> bool {
        sys::vdso_hwcap() & sys::hwcap::HWCAP_A64_BTI != 0
    }

    /// The CPU keeps a shadow stack for this program. The kernel gives none here.
    pub(crate) fn shadow_stack() -> bool {
        false
    }

    /// The floating-point and vector registers of a task are its own.
    pub(crate) fn check_register_files() {
        crate::fpu::check_neon_state_is_per_task();
    }
}
