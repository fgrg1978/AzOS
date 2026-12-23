// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! When the system watchdog asks the OTA boot-good hook: from the configured delay on, once a second, until an answer settles it. At most one ask is queued, so the hook never runs twice at once.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// The state of the ask across watchdog passes.
pub struct BootGoodAsk {
    settled: AtomicBool,
    queued: AtomicBool,
    asked_s: AtomicU64,
}

impl BootGoodAsk {
    pub const fn new() -> Self {
        Self { settled: AtomicBool::new(false), queued: AtomicBool::new(false), asked_s: AtomicU64::new(u64::MAX) }
    }

    // REQ: SC-BOOT-001
    /// One pass at `elapsed_s` seconds of uptime. Queues an ask through `defer` (true: the job was stored) when the hook is installed, the delay has passed, no answer has settled it, none is queued and this second has not asked. A full job table is tried again next pass.
    pub fn pass(&self, elapsed_s: u64, delay_s: u64, installed: bool, defer: impl FnOnce() -> bool) {
        if !installed
            || elapsed_s < delay_s
            || self.settled.load(Ordering::Acquire)
            || self.queued.load(Ordering::Acquire)
            || elapsed_s == self.asked_s.load(Ordering::Relaxed)
        {
            return;
        }
        self.queued.store(true, Ordering::Release);
        if defer() {
            self.asked_s.store(elapsed_s, Ordering::Relaxed);
        } else {
            self.queued.store(false, Ordering::Release);
        }
    }

    // REQ: SC-BOOT-001
    /// The queued ask has run. `settled`: its answer is final, no further ask.
    pub fn done(&self, settled: bool) {
        if settled {
            self.settled.store(true, Ordering::Release);
        }
        self.queued.store(false, Ordering::Release);
    }
}

impl Default for BootGoodAsk {
    fn default() -> Self {
        Self::new()
    }
}
