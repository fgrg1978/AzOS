// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_abi::time::ns_to_ticks_ceil;

/// Monotonic counter. The comparator fires when the counter reaches the deadline.
pub trait TimeSource {
    /// Ticks per second of [`now_ticks`](TimeSource::now_ticks).
    fn hz(&self) -> u64;
    /// Monotonic ticks since reset. Not wall time. The vDSO turns this reading into nanoseconds.
    fn now_ticks(&self) -> u64;
    /// Program the calling CPU's comparator for an absolute tick.
    fn arm(&self, deadline_ticks: u64);
}

/// Tick `ns` nanoseconds from now, rounded up, so the wait cannot end early.
#[inline]
pub fn deadline_after_ns<S: TimeSource>(s: &S, ns: u64) -> u64 {
    #[cfg(feature = "deadline-floor-canary")]
    let ticks = (u128::from(ns) * u128::from(s.hz()) / 1_000_000_000) as u64;
    #[cfg(not(feature = "deadline-floor-canary"))]
    let ticks = ns_to_ticks_ceil(ns, s.hz());
    s.now_ticks().saturating_add(ticks)
}

#[inline]
pub fn deadline_after_ms<S: TimeSource>(s: &S, ms: u64) -> u64 {
    deadline_after_ns(s, ms.saturating_mul(1_000_000))
}

#[inline]
pub fn reached<S: TimeSource>(s: &S, deadline: u64) -> bool {
    s.now_ticks() >= deadline
}

/// Milliseconds since reset, truncated. Split at whole seconds so the
/// multiply cannot overflow. A constant rate needs no 128-bit division.
#[inline]
pub fn now_ms<S: TimeSource>(s: &S) -> u64 {
    ticks_to_ms(s.now_ticks(), s.hz())
}

/// Milliseconds in `t` ticks of a counter at `hz`, truncated.
#[inline]
pub fn ticks_to_ms(t: u64, hz: u64) -> u64 {
    let hz = hz.max(1);
    (t / hz).saturating_mul(1000) + (t % hz) * 1000 / hz
}
