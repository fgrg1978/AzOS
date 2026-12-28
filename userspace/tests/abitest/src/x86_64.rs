// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! x86_64's answers to the checks, under the names the other ISAs give theirs.

#![cfg(target_arch = "x86_64")]

use azos_libsys as sys;

impl crate::Isa {
    /// Where the return from the vDSO entry sits in the callee-saved registers of `SysAbiRec`:
    /// `r12` carries it, the third the probe compares.
    pub(crate) const LINK_SLOT: usize = 2;

    /// The CPU checks that an indirect branch of this program lands on a pad.
    pub(crate) fn landing_pads() -> bool {
        sys::vdso_hwcap() & sys::hwcap::HWCAP_X86_CET_IBT != 0
    }

    /// The CPU keeps a shadow stack for this program.
    pub(crate) fn shadow_stack() -> bool {
        sys::vdso_hwcap() & sys::hwcap::HWCAP_X86_CET_SHSTK != 0
    }

    /// The floating-point and vector registers of a task are its own.
    pub(crate) fn check_register_files() {
        // XMM0-XMM15 and MXCSR: the images are hard-float (`kernel/src/entry/x86_64/fp.rs` saves them on a switch).
        crate::fpu::check_sse_state_is_per_task();
    }
}
