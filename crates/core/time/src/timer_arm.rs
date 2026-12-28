// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Next-event arithmetic. No hardware. Units are counter ticks, not durations.

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// A pending clock ramp's absolute end, and the one CPU whose timer is bounded by it: the others keep their idle and stopped ticks whole.
#[derive(Default)]
pub struct RampEnd {
    end: AtomicU64,
    cpu: AtomicUsize,
}

impl RampEnd {
    pub const fn new() -> Self {
        Self { end: AtomicU64::new(0), cpu: AtomicUsize::new(0) }
    }

    /// Zero when no ramp is pending.
    pub fn get(&self) -> u64 {
        self.end.load(Ordering::Relaxed)
    }

    /// The discipline serializes writers and masks local interrupts. `cpu`, the caller's, takes the end over and is armed:
    /// the CPU that had it may see either pair, and wakes once for nothing at worst.
    pub fn publish(&self, end: u64, cpu: usize, arm: impl FnOnce(u64)) {
        self.cpu.store(cpu, Ordering::Relaxed);
        self.end.store(end, Ordering::Relaxed);
        if end != 0 {
            arm(end);
        }
    }

    /// `from` stops: `to` takes the end over. `true`: ring `to`, whose timer may be far past it.
    pub fn leaves(&self, from: usize, to: usize) -> bool {
        self.get() != 0 && self.cpu.compare_exchange(from, to, Ordering::AcqRel, Ordering::Relaxed).is_ok()
    }

    /// Bound a timer write of `cpu`. If the end has passed (the ISR may be rearming
    /// before running the discipline), retry within one tick period.
    pub fn bound(&self, cpu: usize, next: u64, now: impl FnOnce() -> u64, period: impl FnOnce() -> u64) -> u64 {
        let end = self.get();
        if end == 0 || next <= end || self.cpu.load(Ordering::Relaxed) != cpu {
            return next;
        }
        let now = now();
        next.min(if end <= now { now.saturating_add(period()) } else { end })
    }
}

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

/// A comparator instant and, apart from it, the periodic tick's own instant ([`NOT_ARMED`] where no tick runs).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Event {
    pub at: u64,
    pub tick: u64,
}

impl Event {
    /// An instant that holds no periodic tick (a stopped tick).
    pub const fn alone(at: u64) -> Self {
        Event { at, tick: NOT_ARMED }
    }
}

/// [`next_event`] with the tick's own instant beside it: only [`Cap::Busy`] runs one, and no sleeper moves it.
#[inline]
pub fn next_tick_event(now: u64, nearest: Option<u64>, cap: Cap,
                       period: u64, keepalive: u64, ceiling: u64) -> Event {
    let tick = if cap == Cap::Busy { next_event(now, None, Cap::Busy, period, 0, 0) } else { NOT_ARMED };
    Event { at: next_event(now, nearest, cap, period, keepalive, ceiling), tick }
}

/// Whether `deadline` must move a comparator that already holds `programmed`.
///
/// Only when it is strictly earlier. The event at `programmed` fires first,
/// and that handler reprograms from the nearest sleeper. [`NOT_ARMED`] is never earlier.
#[inline]
pub fn earlier_than_programmed(programmed: u64, deadline: u64) -> bool {
    programmed != NOT_ARMED && deadline < programmed
}

/// Whether the comparator must be written: the record differs, or its event has fired. A one-shot timer that fired is off whatever the record
/// says, and an interrupt can come before its instant.
#[inline]
pub fn must_write(programmed: u64, next: u64, fired: bool) -> bool {
    fired || programmed != next
}

/// Counter ticks since the programmed event fell due, 0 while it is ahead or none was armed.
/// A CPU that runs programs its next event within the interrupt, so a large value is a CPU that stood still or runs masked.
#[inline]
pub fn overdue(programmed: u64, now: u64) -> u64 {
    if programmed == NOT_ARMED { 0 } else { now.saturating_sub(programmed) }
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

/// Lowest watchdog timeout, ms: `hard_floor_ms` (the configuration's floor),
/// or four kicks at the busy tick `1 / sched_hz`, whichever is longer. Hart 0
/// kicks once per tick while busy, and [`KEEPALIVES_PER_TIMEOUT`] of them must
/// fit in a timeout, as the idle keepalive already assumes.
#[inline]
pub const fn watchdog_floor_ms(sched_hz: u64, hard_floor_ms: u32) -> u32 {
    let tick_ms = if sched_hz == 0 { 0 } else { 1_000_u64.div_ceil(sched_hz) };
    let kicks = KEEPALIVES_PER_TIMEOUT * tick_ms;
    if kicks > hard_floor_ms as u64 {
        if kicks > u32::MAX as u64 { u32::MAX } else { kicks as u32 }
    } else {
        hard_floor_ms
    }
}
