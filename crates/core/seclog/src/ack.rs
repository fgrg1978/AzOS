// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ranges `logd` never wrote (`MemObj klog.ack`).
//! A sink-loss counts only records the ring has already dropped and the sealer has folded. A sink can hide a record only once that record is gone.

use crate::lost::Lost;
use core::sync::atomic::{AtomicU64, Ordering};

pub const CLAIMS: usize = 8;

#[derive(Default)]
#[repr(C)]
pub struct Page {
    /// Records before this sequence are written or claimed lost. A new reader starts here.
    pub next: AtomicU64,
    pub beat: AtomicU64,
    /// Claim `k` sits in slot `k % CLAIMS`.
    pub claims: AtomicU64,
    /// `(first, count)` of each claim.
    pub ranges: [[AtomicU64; 2]; CLAIMS],
    writing: AtomicU64,
}

const _: () = assert!(core::mem::size_of::<Page>() <= 4096);

impl Page {
    pub fn claim(&self, first: u64, count: u64) {
        if count == 0 {
            return;
        }
        let k = self.claims.load(Ordering::Relaxed);
        let slot = &self.ranges[(k % CLAIMS as u64) as usize];
        // Publish the reservation before either half of the reused slot.
        self.writing.store(k + 1, Ordering::SeqCst);
        slot[0].store(first, Ordering::SeqCst);
        slot[1].store(count, Ordering::SeqCst);
        self.claims.store(k + 1, Ordering::Release);
    }

    /// The volume took every record before `next` but those of `lost`: claim these, once. A batch the volume refused claims nothing:
    /// its reader goes back and finds the same losses again.
    pub fn commit(&self, lost: &mut Lost<CLAIMS>, next: u64) {
        while let Some((first, count)) = lost.first() {
            self.claim(first, count);
            lost.remove_first();
        }
        self.next.store(next, Ordering::Release);
    }

    /// Claims after `seen`, oldest first. Returns how many exist.
    /// Past [`CLAIMS`], one `None` stands in for the oldest that fell off. The callback runs at most [`CLAIMS`] + 1 times.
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
            let range = (slot[0].load(Ordering::SeqCst), slot[1].load(Ordering::SeqCst));
            let writing = self.writing.load(Ordering::SeqCst);
            f((writing.saturating_sub(k) <= CLAIMS as u64).then_some(range));
        }
        now
    }
}
