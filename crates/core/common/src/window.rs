// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! At most so many grants in a window of time that moves with the clock: the one rule for the restarts of a task and the resets
//! of a device. Two faults a month apart are not the two of one minute.

/// Charge one more grant at `now`: `at[..*n]` are the earlier ones, oldest first, of which those older than `interval` are
/// forgotten (`u64::MAX`: none ever is). The grants in the window with this one, `None` when `most` are in it already; `at`
/// bounds `most`.
pub fn charge(at: &mut [u64], n: &mut u8, most: usize, interval: u64, now: u64) -> Option<u8> {
    let held = (*n as usize).min(at.len());
    let kept = at[..held].iter().filter(|&&t| interval == u64::MAX || now.saturating_sub(t) < interval).count();
    at.copy_within(held - kept..held, 0);
    *n = kept as u8;
    if kept >= most.min(at.len()) {
        return None;
    }
    at[kept] = now;
    *n += 1;
    Some(*n)
}
