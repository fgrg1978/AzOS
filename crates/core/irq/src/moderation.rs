// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Adaptive interrupt moderation, one controller for every device that can wait for several events before it interrupts. The driver says how
//! many events each pass took and applies the [`Profile`] it is given; how the device counts them (a virtio ring index, a NIC's throttle
//! register) is the driver's.
//!
//! The latency an event may pay is fixed (Kconfig `IRQ_MODERATION_US`) and the count adapts: a device waits for as many events as arrive in
//! that time, in powers of two, so a quiet one interrupts at its first event and a busy one once per batch. A move takes two windows in a row
//! that ask for it, and a level is left upwards at four times the rate at which it is left downwards, so a steady rate settles on one level.

/// Interrupt after `events` events, or `usecs` after the first of them: the driver's poll covers the time.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Profile {
    pub events: u16,
    pub usecs: u32,
}

impl Profile {
    /// Every event interrupts.
    pub const IMMEDIATE: Self = Profile { events: 1, usecs: 0 };

    const fn of(level: u32) -> Self {
        if level == 0 { Self::IMMEDIATE } else { Profile { events: 1 << level, usecs: BOUND_US } }
    }
}

/// The longest an event waits for the interrupt.
pub const BOUND_US: u32 = azos_limits::IRQ_MODERATION_US as u32;
/// Largest count: 32 events.
pub const LEVEL_MAX: u32 = 5;
/// How long a rate is measured before it is judged.
pub const WINDOW_US: u64 = 5_000;
/// Windows in a row that ask for the same move before it is made.
const STREAK: i8 = 2;

/// The controller of one device queue.
pub struct Moderator {
    level: u32,
    top: u32,
    /// Start of the window, `None` before the first pass.
    since: Option<u64>,
    events: u64,
    streak: i8,
}

impl Moderator {
    /// `moderate` off: every event interrupts whatever the rate, for a machine whose signed topology runs real-time rows.
    pub const fn new(moderate: bool) -> Self {
        Moderator { level: 0, top: if moderate { LEVEL_MAX } else { 0 }, since: None, events: 0, streak: 0 }
    }

    pub const fn profile(&self) -> Profile {
        Profile::of(self.level)
    }

    /// A pass took `events` events at `now_us`. The new profile when it changed.
    pub fn record(&mut self, events: u32, now_us: u64) -> Option<Profile> {
        let since = *self.since.get_or_insert(now_us);
        self.events += u64::from(events);
        let elapsed = now_us.saturating_sub(since);
        if elapsed < WINDOW_US {
            return None;
        }
        // Events in one latency bound, in sixteenths.
        let load = self.events.saturating_mul(16 * u64::from(BOUND_US)) / elapsed;
        self.since = Some(now_us);
        self.events = 0;
        let up = self.level < self.top && load >= 16 << (self.level + 1);
        let down = self.level > 0 && load < 16 << (self.level - 1);
        self.streak = match (up, down) {
            (true, _) => self.streak.max(0) + 1,
            (_, true) => self.streak.min(0) - 1,
            _ => 0,
        };
        if self.streak.abs() < STREAK || cfg!(feature = "dim-stuck-profile-canary") {
            return None;
        }
        self.level = if self.streak > 0 { self.level + 1 } else { self.level - 1 };
        self.streak = 0;
        Some(self.profile())
    }
}
