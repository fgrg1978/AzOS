// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One consumer of the NIC receive ring at a time.
//!
//! `net_poll` runs from the poll task and inline from recv, accept, and the
//! protocol waits. Two harts popping one connection out of ring order hand TCP
//! a later segment against state the earlier one already stepped, and the
//! handshake reset.
//!
//! [`PassOwner::run`] owns the whole pass (pop + dispatch): a caller that finds
//! one in progress leaves a request and returns; the owner runs one more before
//! it lets go. Frames stay in ring order, and nobody blocks on another hart.
//!
//! The contender stores `again` then reads `busy`; the owner clears `busy`
//! then reads `again` (both `SeqCst`). One of the two sees the other's store,
//! so the request is not lost.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// The owner bit of one receive path, plus a "run once more" request.
pub struct PassOwner {
    busy: AtomicBool,
    again: AtomicBool,
    /// Calls that found a pass in progress and left it a request.
    contended: AtomicU64,
}

impl PassOwner {
    pub const fn new() -> Self {
        PassOwner {
            busy: AtomicBool::new(false),
            again: AtomicBool::new(false),
            contended: AtomicU64::new(0),
        }
    }

    /// Run `pass` as the only pass in progress, then again for every caller
    /// that came in meanwhile. Returns what the last pass returned (`true`:
    /// its budget ran out with frames possibly left), or `false` when
    /// another caller owns the pass: that owner runs one more for this call.
    pub fn run<F: FnMut() -> bool>(&self, mut pass: F) -> bool {
        loop {
            if self.busy
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                self.contended.fetch_add(1, Ordering::Relaxed);
                self.again.store(true, Ordering::SeqCst);
                if self.busy.load(Ordering::SeqCst) {
                    return false;
                }
                // The owner dropped `busy` before it could see `again`. Take the pass.
                continue;
            }
            let more = pass();
            self.busy.store(false, Ordering::SeqCst);
            if more {
                return true;
            }
            if !self.again.swap(false, Ordering::SeqCst) {
                return false;
            }
        }
    }

    /// Calls that found a pass in progress, since boot.
    pub fn contended(&self) -> u64 {
        self.contended.load(Ordering::Relaxed)
    }
}
