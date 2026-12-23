// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `TPIDR_EL0`: a user register, 0 in a thread nobody gave one.

#![cfg(target_arch = "aarch64")]

impl super::Tp {
    #[inline(always)]
    pub(crate) fn read() -> Option<usize> {
        let v: usize;
        // SAFETY: reads a register.
        unsafe { core::arch::asm!("mrs {}, tpidr_el0", out(reg) v, options(nomem, nostack)) };
        Some(v)
    }

    pub(crate) fn write(v: usize) -> bool {
        // SAFETY: a register nothing else in this image uses (no `PT_TLS`).
        unsafe { core::arch::asm!("msr tpidr_el0, {}", in(reg) v, options(nostack)) };
        true
    }
}
