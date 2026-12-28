// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! riscv64's answers to the checks, under the names the other ISAs give theirs.

#![cfg(target_arch = "riscv64")]

impl crate::Isa {
    /// Where the return from the vDSO entry sits in the callee-saved registers of `SysAbiRec`:
    /// `ra` is not among the registers the probe compares.
    pub(crate) const LINK_SLOT: usize = usize::MAX;

    /// The CPU checks that an indirect branch of this program lands on a pad. Zicfilp is not switched on for programs.
    pub(crate) fn landing_pads() -> bool {
        false
    }

    /// The CPU keeps a shadow stack for this program. The kernel gives none here.
    pub(crate) fn shadow_stack() -> bool {
        false
    }

    /// The floating-point and vector registers of a task are its own.
    pub(crate) fn check_register_files() {
        // V, and a new process's zero file; it reaps its child by TID.
        crate::riscv64_vector::check_vector_state();
        crate::riscv64_fregs::check_float_state();
    }
}
