// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use core::sync::atomic::{AtomicU8, Ordering};

/// Listen only when a login can be authenticated. With nobody to log in, the port is an exposed parser.
pub const fn may_listen(logins: usize) -> bool {
    logins != 0 || cfg!(feature = "sshd-listen-canary")
}

/// What the host-key step does with a pool that may not be seeded yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeedStep {
    Go,
    /// Not seeded: say so, once per [`SeedWait::NOTE_MS`].
    Note,
    Wait,
}

/// The wait for the pool's first seed. A host key made before it would be guessable, so none is made.
pub struct SeedWait {
    next_note: u64,
}

impl SeedWait {
    pub const NOTE_MS: u64 = 10_000;

    pub const fn new() -> Self {
        Self { next_note: 0 }
    }

    pub fn step(&mut self, now: u64, seeded: bool) -> SeedStep {
        if seeded || cfg!(feature = "sshd-unseeded-canary") {
            return SeedStep::Go;
        }
        if now < self.next_note {
            return SeedStep::Wait;
        }
        self.next_note = now.saturating_add(Self::NOTE_MS);
        SeedStep::Note
    }
}

/// One record per window: a flood costs one append per window, not one per connection.
pub struct Refusals {
    pending: u32,
    /// Time of the last record, in ms. `None` until one is written.
    last: Option<u64>,
    window_ms: u64,
}

impl Refusals {
    pub const fn new(window_ms: u64) -> Self {
        Self { pending: 0, last: None, window_ms }
    }

    /// `Some(n)` is this refusal plus those held back. `None` means it is only counted.
    pub fn refused(&mut self, now: u64) -> Option<u32> {
        self.pending = self.pending.saturating_add(1);
        if self.last.is_some_and(|t| now.saturating_sub(t) < self.window_ms) {
            return None;
        }
        self.last = Some(now);
        Some(core::mem::take(&mut self.pending))
    }

    /// Count still waiting when the window ends. The counter outlives the
    /// connection, so a window still produces one record.
    pub fn flush_due(&mut self, now: u64) -> Option<u32> {
        if self.pending == 0 {
            return None;
        }
        if !cfg!(feature = "sshd-flush-canary") && self.last.is_some_and(|t| now.saturating_sub(t) < self.window_ms) {
            return None;
        }
        self.last = Some(now);
        Some(core::mem::take(&mut self.pending))
    }
}

/// Treat the domain as short from here up. `azos_libsys` uses 1 for reclaim and 2 for critical.
const PRESSURE_WARNING: u8 = 1;

/// Last level the kernel reported. It only posts on a change, so silence is not "back to normal".
/// A free function reads this static, so the level has to live in an atomic.
pub struct Pressure {
    level: AtomicU8,
}

impl Pressure {
    pub const fn new() -> Self {
        Self { level: AtomicU8::new(0) }
    }

    /// `next` yields queued levels oldest first, then `None`. The last is the level the Domain is at.
    pub fn short(&self, mut next: impl FnMut() -> Option<u8>) -> bool {
        while let Some(level) = next() {
            self.level.store(level, Ordering::Relaxed);
        }
        self.level.load(Ordering::Relaxed) >= PRESSURE_WARNING
    }
}

pub trait Volume {
    fn append(&mut self, rec: &[u8]) -> bool;
    /// Archive the full log and start a new one. `false` leaves the current log in place.
    fn rotate(&mut self) -> bool;
}

/// A failed append or rotation latches the log shut. A later write must not cover a rotation that never landed.
/// `retry` (`SSHD_LOG_RETRY`) clears the latch on the next connection. A volume that was briefly full still has to leave a durable record.
pub struct Trail {
    len: usize,
    max: usize,
    retry: bool,
    failed: bool,
}

impl Trail {
    pub const fn new(max: usize, retry: bool) -> Self {
        Self { len: 0, max, retry, failed: false }
    }

    pub fn set_len(&mut self, len: usize) {
        self.len = len;
    }

    pub fn begin_connection(&mut self) {
        if self.retry && !cfg!(feature = "sshd-log-latch-canary") {
            self.failed = false;
        }
    }

    /// `true` only when `rec` reached the file. Rotate first if this record would pass the cap.
    pub fn record(&mut self, volume: &mut impl Volume, rec: &[u8]) -> bool {
        if self.failed {
            return false;
        }
        if self.len + rec.len() > self.max {
            if !volume.rotate() {
                self.failed = true;
                return false;
            }
            self.len = 0;
        }
        if volume.append(rec) {
            self.len += rec.len();
            true
        } else {
            self.failed = true;
            false
        }
    }
}
