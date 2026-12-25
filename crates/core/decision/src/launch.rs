// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which launch a record is about, taken when it is written: a task id or a Domain key may name another later, a launch id never does.

azos_common::ro_hook! {
    /// Launch id of the subject of a record of a rule. Loads only: a record is written from fault and e-stop paths.
    static LAUNCH: fn(u8, u32) -> u64;
}

/// Install the source (the kernel, at boot, with the scheduler).
pub fn set_launch_of(f: fn(u8, u32) -> u64) {
    LAUNCH.set(f);
}

/// 0 when the subject is of no Domain ([`crate::owned::subject_of`]), is gone, or no source is installed.
#[inline(never)]
pub(crate) fn of(rule: u8, subject: u32) -> u64 {
    LAUNCH.get().map_or(0, |f| f(rule, subject))
}
