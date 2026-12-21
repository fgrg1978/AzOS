// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#[inline]
pub fn resolve<T: Copy>(cmd: T, cmd_ts: u64, zero_at: u64, stop: T) -> T {
    if zero_at != 0 && zero_at >= cmd_ts { stop } else { cmd }
}

/// `cmd_age` is the channel's own age, `u64::MAX` when never published.
#[inline]
pub fn age(cmd_age: u64, now: u64, zero_at: u64) -> u64 {
    if zero_at == 0 { cmd_age } else { cmd_age.min(now.saturating_sub(zero_at)) }
}

/// A command published before the e-stop release was under the latch and must not move the machine. Only one published after it does.
#[inline]
pub fn zero_floor(zero_at: u64, cleared_at: u64) -> u64 {
    #[cfg(not(feature = "cleared-at-canary"))]
    {
        zero_at.max(cleared_at)
    }
    #[cfg(feature = "cleared-at-canary")]
    {
        let _ = cleared_at;
        zero_at
    }
}
