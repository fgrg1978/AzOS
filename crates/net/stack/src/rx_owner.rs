// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One NIC receive consumer. Two harts popping one connection out of order step TCP on a later segment first.
//! The contender stores `again` then loads `busy`. The owner clears `busy` then loads `again`. Both are `SeqCst`, so one side sees the other.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub struct PassOwner {
    busy: AtomicBool,
    again: AtomicBool,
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

    /// `true` when the last pass hit its budget with frames possibly left. `false` when another owner runs this call's pass.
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
                // The owner cleared `busy` before seeing `again`.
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

    pub fn contended(&self) -> u64 {
        self.contended.load(Ordering::Relaxed)
    }
}
