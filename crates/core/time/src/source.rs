// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Monotonic counter and comparator, with no hardware.
//!
//! Helpers are generic so a host test can pass a fake. The kernel's
//! [`crate::ArchTime`] is zero-sized, so every call inlines.

use azos_abi::time::ns_to_ticks_ceil;

/// A monotonic tick counter running at [`hz`](TimeSource::hz), and the
/// comparator that interrupts when the counter reaches a deadline.
pub trait TimeSource {
    /// Ticks per second of [`now_ticks`](TimeSource::now_ticks).
    fn hz(&self) -> u64;
    /// Monotonic ticks since reset, never wall-clock; the vDSO converts this reading.
    fn now_ticks(&self) -> u64;
    /// Program the calling CPU's comparator for an absolute instant.
    fn arm(&self, deadline_ticks: u64);
}

/// The instant `ns` nanoseconds from now, rounded up: a wait that ends at it
/// never ends early.
#[inline]
pub fn deadline_after_ns<S: TimeSource>(s: &S, ns: u64) -> u64 {
    #[cfg(feature = "deadline-floor-canary")]
    let ticks = (u128::from(ns) * u128::from(s.hz()) / 1_000_000_000) as u64;
    #[cfg(not(feature = "deadline-floor-canary"))]
    let ticks = ns_to_ticks_ceil(ns, s.hz());
    s.now_ticks().saturating_add(ticks)
}

/// [`deadline_after_ns`] for milliseconds.
#[inline]
pub fn deadline_after_ms<S: TimeSource>(s: &S, ms: u64) -> u64 {
    deadline_after_ns(s, ms.saturating_mul(1_000_000))
}

/// Whether `deadline` has been reached.
#[inline]
pub fn reached<S: TimeSource>(s: &S, deadline: u64) -> bool {
    s.now_ticks() >= deadline
}

/// Milliseconds since reset, truncated: `ticks * 1000 / hz` at any rate,
/// 1 kHz or not. Split at whole seconds so the product never overflows and
/// a constant rate divides with no 128-bit call.
#[inline]
pub fn now_ms<S: TimeSource>(s: &S) -> u64 {
    let (t, hz) = (s.now_ticks(), s.hz().max(1));
    (t / hz).saturating_mul(1000) + (t % hz) * 1000 / hz
}
