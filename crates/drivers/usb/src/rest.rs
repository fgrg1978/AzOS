// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! How long the task that serves the controllers may sleep. Each part that has something to do at a time, or waits for an answer that may not come, says so after its turn.

/// What the parts said. While all of them rest, only an interrupt, a kick or the watchdog ends the sleep.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rest {
    /// When a part that rests wants to be called again. `None`: one does not rest.
    until_us: Option<u64>,
    /// When an enumeration goes on.
    due_us: u64,
    /// A driver queued a transfer after the core's turn.
    more: bool,
}

impl Rest {
    pub const fn new() -> Rest {
        Rest { until_us: Some(u64::MAX), due_us: u64::MAX, more: false }
    }

    /// One part: at rest, or not.
    pub fn and(&mut self, at_rest: bool) {
        self.and_until(at_rest.then_some(u64::MAX));
    }

    /// One part: when it wants to be called again, `None` when it does not rest.
    pub fn and_until(&mut self, until_us: Option<u64>) {
        self.until_us = self.until_us.zip(until_us).map(|(a, b)| a.min(b));
    }

    pub fn due(&mut self, at_us: Option<u64>) {
        self.due_us = self.due_us.min(at_us.unwrap_or(u64::MAX));
    }

    pub fn more(&mut self, more: bool) {
        self.more |= more;
    }

    /// Take another turn before any sleep.
    pub fn wants_more(&self) -> bool {
        self.more
    }

    /// The sleep, in milliseconds: at least 1. `poll_ms` is the period while a part does not rest, `watchdog_ms` the longest sleep while all do.
    pub fn nap_ms(&self, now_us: u64, poll_ms: u64, watchdog_ms: u64) -> u64 {
        let (at, most) = match self.until_us {
            _ if self.more => return 1,
            Some(until) => (until.min(self.due_us), watchdog_ms.max(poll_ms)),
            None => (self.due_us, poll_ms),
        };
        (at.saturating_sub(now_us) / 1000).clamp(1, most)
    }
}

impl Default for Rest {
    fn default() -> Self {
        Rest::new()
    }
}
