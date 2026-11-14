// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Work a task finds at its next return to user mode: a Linux signal its mask
//! lets through or a `rt_sigreturn` to apply (`scheduler::signal`), a foreign
//! reflect or resume (`crate::foreign`). [`WORK`] counts the slots with any;
//! the trap paths load it once and call out of line only when it is not zero.
//!
//! A kernel with neither personality has no such work and no word: [`pending`]
//! is the constant `false`.

#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
pub static WORK: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Is there return work anywhere? One relaxed load.
#[inline(always)]
pub fn pending() -> bool {
    #[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
    {
        WORK.load(core::sync::atomic::Ordering::Relaxed) != 0
    }
    #[cfg(not(any(feature = "personality-linux", feature = "personality-foreign")))]
    {
        false
    }
}
