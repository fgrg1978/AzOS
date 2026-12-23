// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Sleeping on the clock `vdso_now_ns` reads, typed.

use azos_abi::call_error::SleepError;
use azos_abi::syscall_nr::{sleep_args, SLEEP_RELATIVE, SYS_SLEEP_UNTIL};

use super::syscall3;

/// What a sleep did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Sleep {
    /// The caller blocked until the deadline.
    Slept,
    /// The deadline had already passed; the caller did not block.
    Overrun,
}

/// Block until absolute `deadline_ns`. Add the period to a kept deadline so an overrun does not accumulate drift.
#[inline(always)]
pub fn sleep_until(deadline_ns: u64) -> Result<Sleep, SleepError> {
    slept(sleep(deadline_ns, 0))
}

/// Block for `ns` nanoseconds from now.
#[inline(always)]
pub fn sleep_for(ns: u64) -> Result<Sleep, SleepError> {
    slept(sleep(ns, SLEEP_RELATIVE))
}

#[inline(always)]
fn sleep(ns: u64, flags: u64) -> isize {
    let [a, b, c] = sleep_args(ns, flags, usize::BITS);
    unsafe { syscall3(SYS_SLEEP_UNTIL, a, b, c) }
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
