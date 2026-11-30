// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use core::sync::atomic::{AtomicU8, Ordering};

/// Listen only when a login can be authenticated. With nobody to log in, the port is an exposed parser.
pub const fn may_listen(logins: usize) -> bool {
    logins != 0 || cfg!(feature = "sshd-listen-canary")
}

/// One record per window: a flood costs one append per window, not one per connection.
pub struct Refusals {
    pending: u32,
    /// When the last record was written, ms (`None` before the first).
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

    /// Pending count once the window has elapsed. It outlives the connection,
    /// so one refusal per connection is still one record a window.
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

/// Short from this level: 1 warning (reclaim is due), 2 critical (`azos_libsys::pressure_level`).
const PRESSURE_WARNING: u8 = 1;

/// Last reported level. The kernel events on a change, so silence is not a return to normal.
/// A plain `fn` reads this static, hence the atomic.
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
    /// Keep the full log as the previous one and start a new one. False leaves the log as it was.
    fn rotate(&mut self) -> bool;
}

/// A failed append or rotation stops the log: nothing is written over an unsaved rotation.
/// `retry` (Kconfig `SSHD_LOG_RETRY`) tries the next connection. Without it the log stays stopped.
/// A volume that was full or busy for a moment must not leave the process without a durable record.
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

    /// Write `rec`, rotating first when it would pass the limit. True if it reached the file.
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
