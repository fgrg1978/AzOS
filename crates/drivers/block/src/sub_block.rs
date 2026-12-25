// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Runs that are not whole logical blocks of the device: which blocks they cut, and who may rewrite one.
//! A cut block is read, changed and written back as one command of one block, so a power cut tears the neighbours' sectors no more than any write of that block does.

use alloc::vec::Vec;
use crate::queue::{Sleepers, SPACE_SLICE_NS};
use azos_sync::waitstat::Site;
use azos_sync::SpinLock;
use core::sync::atomic::{AtomicU32, Ordering};

/// A copy of whole blocks around a run that cuts them. Wiped when dropped: the sectors beside the caller's are somebody else's, and a block of
/// the record store holds the link key and the entropy seed. One wipe of 4 KiB beside a disk command, so every such run pays it.
pub struct BlockBuf(Vec<u8>);

impl BlockBuf {
    /// `bytes` zeroed bytes. `None` without memory for them.
    pub fn new(bytes: usize) -> Option<BlockBuf> {
        let mut v = Vec::new();
        v.try_reserve_exact(bytes).ok()?;
        v.resize(bytes, 0);
        Some(BlockBuf(v))
    }
}

impl core::ops::Deref for BlockBuf {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl core::ops::DerefMut for BlockBuf {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl Drop for BlockBuf {
    fn drop(&mut self) {
        self.0.fill(0);
        // Read after the fill, or the optimiser may drop stores to memory about to be freed.
        core::hint::black_box(&self.0[..]);
        #[cfg(test)]
        DROPPED.with(|d| d.borrow_mut().push((self.0.len(), self.0.iter().all(|b| *b == 0))));
    }
}

#[cfg(test)]
std::thread_local! {
    /// The length of every buffer this thread dropped, and whether it held nothing but zeros by then.
    pub static DROPPED: core::cell::RefCell<Vec<(usize, bool)>> = const { core::cell::RefCell::new(Vec::new()) };
}

/// `n` sectors of one logical block, from its sector `from`. The block starts at `block`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Edge {
    pub block: u64,
    pub from: u32,
    pub n: u32,
}

/// A run as whole blocks, `(first sector, sectors)`, and the blocks it cuts at either end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Split {
    pub head: Option<Edge>,
    pub body: (u64, u32),
    pub tail: Option<Edge>,
}

/// Cut `count` sectors at `sector` at the blocks of `per` sectors. The caller checked that the end does not overflow.
pub fn split(per: u32, sector: u64, count: u32) -> Split {
    let from = (sector % per as u64) as u32;
    let head = if from == 0 { 0 } else { (per - from).min(count) };
    let whole = (count - head) / per * per;
    let tail = count - head - whole;
    let body = sector + head as u64;
    Split {
        head: (head != 0).then_some(Edge { block: sector - from as u64, from, n: head }),
        body: (body, whole),
        tail: (tail != 0).then_some(Edge { block: body + whole as u64, from: 0, n: tail }),
    }
}

/// Writes at once on a device of larger blocks. One more waits.
const CLAIMS: usize = 8;

/// The sectors writes are working on, on a device whose logical block is larger than a sector.
/// A claim is held across the device wait, and only a write of the same blocks waits for it: writes of other blocks run beside it.
/// A writer claims before it holds a ticket and never holds two claims, so claims cannot wait in a circle.
pub struct BlockClaims {
    /// `[first, end)`; empty when free.
    held: SpinLock<[(u64, u64); CLAIMS]>,
    epoch: AtomicU32,
    waiters: Sleepers,
}

impl BlockClaims {
    pub const fn new() -> Self {
        BlockClaims {
            held: SpinLock::new([(0, 0); CLAIMS]),
            epoch: AtomicU32::new(0),
            waiters: Sleepers::new(Site::BlockSpace),
        }
    }

    /// Claim `[first, end)`, not empty, unless a held claim meets it.
    pub fn try_claim(&self, first: u64, end: u64) -> Option<BlockClaim<'_>> {
        let mut held = self.held.lock();
        let meets = held.iter().any(|&(f, e)| f < end && first < e);
        if meets && !cfg!(feature = "blk-rmw-unclaimed-canary") {
            return None;
        }
        let slot = held.iter().position(|&(f, e)| f == e)?;
        held[slot] = (first, end);
        Some(BlockClaim { of: self, slot })
    }

    /// [`try_claim`](Self::try_claim), sleeping until it succeeds. The caller holds no ticket and no claim.
    pub fn claim(&self, first: u64, end: u64) -> BlockClaim<'_> {
        azos_sync::lockdep::might_wait_device("block claim");
        loop {
            let seen = self.epoch.load(Ordering::SeqCst);
            if let Some(c) = self.try_claim(first, end) {
                return c;
            }
            self.waiters.sleep(SPACE_SLICE_NS, || self.epoch.load(Ordering::SeqCst) != seen);
        }
    }
}

/// Sectors held until this drops.
pub struct BlockClaim<'a> {
    of: &'a BlockClaims,
    slot: usize,
}

impl Drop for BlockClaim<'_> {
    fn drop(&mut self) {
        self.of.held.lock()[self.slot] = (0, 0);
        self.of.epoch.fetch_add(1, Ordering::SeqCst);
        self.of.waiters.wake_all();
    }
}
