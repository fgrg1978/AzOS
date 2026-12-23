// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Return-to-user work: a Linux signal or `rt_sigreturn`, or a foreign reflect or resume. With neither personality, [`pending`] is always false.

#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
use crate::syscall_work::{self, RETURN_WORK};

#[inline(always)]
pub fn pending() -> bool {
    #[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
    {
        RETURN_WORK.any(syscall_work::word())
    }
    #[cfg(not(any(feature = "personality-linux", feature = "personality-foreign")))]
    {
        false
    }
}

/// One more task has work. Before another CPU can take it: a count that falls first hides another task's.
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
pub fn work_added() {
    syscall_work::up(RETURN_WORK);
}

#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
pub fn work_done() {
    syscall_work::down(RETURN_WORK);
}
