// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Return-to-user work: a Linux signal or `rt_sigreturn`, or a foreign reflect or resume. With neither personality, [`pending`] is always false.

#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
pub static WORK: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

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
