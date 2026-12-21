// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Next-event arithmetic. No hardware. Units are counter ticks, not durations.

/// Comparator value before this hart has programmed it. The block path does
/// not arm that hart: its timer interrupt is not up yet.
pub const NOT_ARMED: u64 = 0;

/// What bounds the next event when no sleeper is sooner.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cap {
    /// A task is running. Bound is the scheduler period (`now + period`).
    Busy,
    /// Idle hart 0 with a watchdog armed. Bound is the keepalive
    /// (`now + keepalive`); that timer interrupt feeds the dog.
    IdleKeepalive,
    /// Any other idle hart. Nearest sleeper, or `now + ceiling` if none.
    /// An idle hart other than 0 is woken by IPI.
    IdleCeiling,
}

/// Instant to program. [`Cap::Busy`] and [`Cap::IdleKeepalive`] take
/// `min(nearest, now + cap)`. [`Cap::IdleCeiling`] takes the nearest sleeper,
/// or `now + ceiling`. Saturating: a wrapping add must not panic in the timer ISR.
#[inline]
pub fn next_event(now: u64, nearest: Option<u64>, cap: Cap,
                  period: u64, keepalive: u64, ceiling: u64) -> u64 {
    let bound = match cap {
        Cap::Busy => now.saturating_add(period),
        Cap::IdleKeepalive => now.saturating_add(keepalive),
        Cap::IdleCeiling => return match nearest {
            Some(d) => d,
            None => now.saturating_add(ceiling),
        },
    };
    match nearest {
        Some(d) => d.min(bound),
        None => bound,
    }
}

/// Whether `deadline` must move a comparator that already holds `programmed`.
///
/// Only when it is strictly earlier. The event at `programmed` fires first,
/// and that handler reprograms from the nearest sleeper. [`NOT_ARMED`] is never earlier.
#[inline]
pub fn earlier_than_programmed(programmed: u64, deadline: u64) -> bool {
    programmed != NOT_ARMED && deadline < programmed
}

/// Hart-0 keepalives in one watchdog timeout. Only hart 0's timer interrupt
/// feeds the dog, and three in a row can be lost or late (masked interrupts,
/// a long section, re-arm lag) before it fires. Linux pings at timeout/2.
pub const KEEPALIVES_PER_TIMEOUT: u64 = 4;

/// Idle keepalive period, microseconds, for a watchdog of `timeout_ms`.
/// `None` when `timeout_ms == 0`: nothing is armed, so idle hart 0 needs no
/// periodic interrupt.
#[inline]
pub const fn keepalive_us(timeout_ms: u32) -> Option<u64> {
    if timeout_ms == 0 {
        None
    } else {
        Some((timeout_ms as u64).saturating_mul(1_000) / KEEPALIVES_PER_TIMEOUT)
    }
}
