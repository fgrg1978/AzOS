// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Sleeping on the clock `vdso_now_ns` reads, typed.

use azos_abi::call_error::SleepError;
use azos_abi::syscall_nr::{SLEEP_RELATIVE, SYS_SLEEP_UNTIL};

use super::syscall2;

/// What a sleep did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Sleep {
    /// The caller blocked until the deadline.
    Slept,
    /// The deadline had already passed; the caller did not block.
    Overrun,
}

/// Block until `deadline_ns`. A periodic loop keeps its deadline and adds the
/// period each time, so no drift accumulates:
///
/// ```ignore
/// let mut next = sys::vdso_now_ns() + PERIOD_NS;
/// loop {
///     work();
///     if sys::time::sleep_until(next) == Ok(sys::time::Sleep::Overrun) { missed += 1; }
///     next += PERIOD_NS;
/// }
/// ```
#[inline(always)]
pub fn sleep_until(deadline_ns: u64) -> Result<Sleep, SleepError> {
    slept(unsafe { syscall2(SYS_SLEEP_UNTIL, deadline_ns, 0) })
}

/// Block for `ns` nanoseconds from now.
#[inline(always)]
pub fn sleep_for(ns: u64) -> Result<Sleep, SleepError> {
    slept(unsafe { syscall2(SYS_SLEEP_UNTIL, ns, SLEEP_RELATIVE) })
}

#[inline(always)]
fn slept(r: isize) -> Result<Sleep, SleepError> {
    match r {
        0 => Ok(Sleep::Slept),
        1 => Ok(Sleep::Overrun),
        r => Err(sleep_error(r)),
    }
}

#[cold]
#[inline(never)]
fn sleep_error(w: isize) -> SleepError {
    SleepError::from_word(w)
}
