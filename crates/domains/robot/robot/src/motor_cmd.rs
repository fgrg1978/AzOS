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

/// A command granted at another arming than the current one is a stop: a stop landed since, whether or not the latch is clear again.
#[inline]
pub fn resolve_arming<T: Copy>(cmd: T, granted: u64, now: u64, stop: T) -> T {
    #[cfg(not(feature = "stale-arming-canary"))]
    {
        if granted != now { stop } else { cmd }
    }
    #[cfg(feature = "stale-arming-canary")]
    {
        let _ = (granted, now, stop);
        cmd
    }
}

/// The command the control loop reads: the published one, zeroed by a whole stop (`zero_at`, already floored at the last release), by a change of arming since it was granted, and per wheel by that wheel's own stop.
pub fn read_command(cmd: (i32, i32), cmd_ts: u64, zero_at: u64, granted: u64, now: u64, wheel_zero_at: [u64; 2]) -> (i32, i32) {
    let cmd = resolve(cmd, cmd_ts, zero_at, (0, 0));
    let cmd = resolve_arming(cmd, granted, now, (0, 0));
    (resolve(cmd.0, cmd_ts, wheel_zero_at[0], 0), resolve(cmd.1, cmd_ts, wheel_zero_at[1], 0))
}

/// A stick within this many percent of centre is neutral.
pub const RC_NEUTRAL_PCT: i32 = 2;

/// After a stop, and after its signed release, both wheels stay at 0 under a manual override until both sticks are neutral: sticks held off centre through the release must not drive the robot at once. `held` is whether the hold stands. Returns the speeds to drive and whether it still stands.
#[inline]
pub fn rc_after_release(sticks: (i32, i32), held: bool) -> ((i32, i32), bool) {
    #[cfg(feature = "rc-stop-ignored-canary")]
    {
        let _ = held;
        return (sticks, false);
    }
    #[cfg(not(feature = "rc-stop-ignored-canary"))]
    if held && (sticks.0.abs() > RC_NEUTRAL_PCT || sticks.1.abs() > RC_NEUTRAL_PCT) { ((0, 0), true) } else { (sticks, false) }
}
