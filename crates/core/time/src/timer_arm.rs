// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Next-event arithmetic, with no hardware. Units are counter ticks, never durations.

/// Record before a hart has programmed its comparator. The block path does
/// not arm that hart: its timer interrupt is not set up yet.
pub const NOT_ARMED: u64 = 0;

/// What caps the next event when no sleeper is nearer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cap {
    /// A task is running: the scheduler period (`now + period`).
    Busy,
    /// Idle hart 0 while a hardware watchdog is armed: the keepalive
    /// (`now + keepalive`) whose timer interrupt feeds it.
    IdleKeepalive,
    /// Any other idle hart: the nearest sleeper if there is one, else the
    /// self-heal ceiling (`now + ceiling`). An idle non-0 hart is woken by IPI.
    IdleCeiling,
}

/// Instant to program: `min(nearest, now + cap)` for [`Cap::Busy`] and
/// [`Cap::IdleKeepalive`]; the nearest sleeper, or `now + ceiling`, for
/// [`Cap::IdleCeiling`]. Saturating, so an overflow cannot panic the timer ISR.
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

/// Whether `deadline` must move a comparator that holds `programmed`.
///
/// Only when it is strictly earlier: the event at `programmed` comes first
/// and its handler reprograms from the nearest sleeper. [`NOT_ARMED`] is no.
#[inline]
pub fn earlier_than_programmed(programmed: u64, deadline: u64) -> bool {
    programmed != NOT_ARMED && deadline < programmed
}

/// Hart-0 keepalives per watchdog timeout. The feed is only hart 0's timer
/// interrupt, and three in a row may be lost or late (interrupts masked, a
/// long section, re-arm lag) before the watchdog fires. Linux pings at timeout/2.
pub const KEEPALIVES_PER_TIMEOUT: u64 = 4;

/// Idle keepalive period, in microseconds, for a watchdog armed with
/// `timeout_ms`. `None` when none is armed (`timeout_ms == 0`): idle hart 0
/// then needs no periodic interrupt.
#[inline]
pub const fn keepalive_us(timeout_ms: u32) -> Option<u64> {
    if timeout_ms == 0 {
        None
    } else {
        Some((timeout_ms as u64).saturating_mul(1_000) / KEEPALIVES_PER_TIMEOUT)
    }
}
