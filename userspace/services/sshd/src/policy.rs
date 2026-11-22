// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Three decisions of the daemon that are not I/O, kept apart so the host
//! tests can drive them: how often a refused connection is allowed to write a
//! record, whether the Domain is short of memory, and what becomes of the
//! volume's log after a write fails.

use core::sync::atomic::{AtomicU8, Ordering};

/// Does the server open its port? Only when a login can be authenticated: a
/// listener with no user to log in is an exposed parser with nothing behind it.
pub const fn may_listen(logins: usize) -> bool {
    logins != 0 || cfg!(feature = "sshd-listen-canary")
}

/// Refused connections are counted and written as one record per window, so a
/// flood of them costs one append per window and not one per connection.
pub struct Refusals {
    /// Refused since the last record.
    pending: u32,
    /// When the last record was written, ms (`None` before the first).
    last: Option<u64>,
    window_ms: u64,
}

impl Refusals {
    pub const fn new(window_ms: u64) -> Self {
        Self { pending: 0, last: None, window_ms }
    }

    /// A connection was refused at `now`. `Some(n)` is the number to record
    /// now (this one and those held back); `None` means it is only counted.
    pub fn refused(&mut self, now: u64) -> Option<u32> {
        self.pending = self.pending.saturating_add(1);
        if self.last.is_some_and(|t| now.saturating_sub(t) < self.window_ms) {
            return None;
        }
        self.last = Some(now);
        Some(core::mem::take(&mut self.pending))
    }

    /// Held back and due: a window has passed since the last record, so what
    /// is pending is recorded now. The count survives a connection that ends
    /// inside the window and is recorded when the window is over, so a peer
    /// that sends one refusal per connection costs one record a window too.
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

/// The level of a Domain's pressure event from which memory is short: 1,
/// warning (reclaim is due), and 2, critical (`azos_libsys::pressure_level`).
const PRESSURE_WARNING: u8 = 1;

/// The last level the Domain's pressure port reported, which the allocator asks
/// for where it is about to take a block (`UserAlloc::watch_pressure`). The
/// kernel sends an event on a CHANGE of level, so the level has to be kept
/// between asks: no event since the last one means the level is the same, not
/// that it is back to normal. It is a static the allocator's probe (a plain
/// `fn`) reads, hence the atomic.
pub struct Pressure {
    level: AtomicU8,
}

impl Pressure {
    pub const fn new() -> Self {
        Self { level: AtomicU8::new(0) }
    }

    /// Is memory short now? `next` yields the level of each event the port
    /// holds, oldest first, and `None` when it is drained; the last one is the
    /// level the Domain is at.
    pub fn short(&self, mut next: impl FnMut() -> Option<u8>) -> bool {
        while let Some(level) = next() {
            self.level.store(level, Ordering::Relaxed);
        }
        self.level.load(Ordering::Relaxed) >= PRESSURE_WARNING
    }
}

/// The volume under the decision log: what [`Trail`] needs of it.
pub trait Volume {
    /// Append `rec` to the log file; false if it could not be written.
    fn append(&mut self, rec: &[u8]) -> bool;
    /// Keep the full log as the previous one and start a new one; false if it
    /// could not be saved, which leaves the log as it was.
    fn rotate(&mut self) -> bool;
}

/// The decision log's state: its size, and whether the last write failed.
///
/// A failed append or rotation stops the log writing (a record is never
/// written over what a failed rotation has not saved). With `retry` (Kconfig
/// `SSHD_LOG_RETRY`) the next connection tries again: a volume that was full or
/// busy for a moment must not leave the rest of the process's life without a
/// durable record. Without it the log stays stopped.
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

    /// Bytes in the log file, as found at start.
    pub fn set_len(&mut self, len: usize) {
        self.len = len;
    }

    /// A connection starts: a log that failed is tried again.
    pub fn begin_connection(&mut self) {
        if self.retry && !cfg!(feature = "sshd-log-latch-canary") {
            self.failed = false;
        }
    }

    /// Write `rec`, rotating first when it would pass the limit. True if it
    /// reached the file.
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
