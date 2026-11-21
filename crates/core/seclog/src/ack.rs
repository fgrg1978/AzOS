// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The sink's page (`MemObj klog.ack`): ranges `logd` never wrote. The kernel
//! declares [`crate::kind::SINK_LOSS`] only for the part the ring has dropped
//! and the sealer folded, so a sink can hide only what was gone.

use core::sync::atomic::{AtomicU64, Ordering};

/// Claims the page holds. The kernel reads them every pass.
pub const CLAIMS: usize = 8;

#[repr(C)]
pub struct Page {
    /// The next security record the sink will read: every one before it is written or claimed lost. A new reader starts here.
    pub next: AtomicU64,
    /// Bumped by the sink every period: the kernel knows it is alive.
    pub beat: AtomicU64,
    /// Claims written since the page was made; claim `k` is in slot `k % CLAIMS`.
    pub claims: AtomicU64,
    /// `(first, count)` of each claim.
    pub ranges: [[AtomicU64; 2]; CLAIMS],
}

const _: () = assert!(core::mem::size_of::<Page>() <= 4096);

impl Page {
    /// The sink: it lost `count` records from `first`.
    pub fn claim(&self, first: u64, count: u64) {
        if count == 0 {
            return;
        }
        let k = self.claims.load(Ordering::Relaxed);
        let slot = &self.ranges[(k % CLAIMS as u64) as usize];
        slot[0].store(first, Ordering::Relaxed);
        slot[1].store(count, Ordering::Relaxed);
        self.claims.store(k + 1, Ordering::Release);
    }

    /// Claims after the `seen` first ones, oldest first, and how many there are now. More than [`CLAIMS`] drops the oldest as one `None`. At most [`CLAIMS`] + 1 calls.
    pub fn read_claims(&self, seen: u64, mut f: impl FnMut(Option<(u64, u64)>)) -> u64 {
        let now = self.claims.load(Ordering::Acquire);
        if now < seen {
            return now;
        }
        let from = seen.max(now.saturating_sub(CLAIMS as u64));
        if from > seen {
            f(None);
        }
        for k in from..now {
            let slot = &self.ranges[(k % CLAIMS as u64) as usize];
            f(Some((slot[0].load(Ordering::Relaxed), slot[1].load(Ordering::Relaxed))));
        }
        now
    }
}
