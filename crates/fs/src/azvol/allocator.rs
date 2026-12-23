// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Block allocation of [`Core`]: runs out of the free-space map, the deferred and snapshot-held frees, and the undo of an open transaction.
//! A block freed in the open transaction is free at once, one a snapshot names goes to the dead list, any other waits for the commit that stops naming it.
//! Blocks held for swap are used in memory only and outside every transaction: a rollback never frees them.

use alloc::vec::Vec;

use super::dev::BlockDev;
use super::engine::Core;
use super::snap::{self, DeadEnt};
use super::Error;

/// Longest run the allocator hands out at once (64 MiB).
pub const MAX_RUN: u32 = 1 << 14;

impl<D: BlockDev> Core<D> {
    pub fn txn_gen(&self) -> u64 {
        self.gen + 1
    }

    /// A free run of at most `want` blocks (next-fit), marked used.
    pub fn alloc(&mut self, want: u32) -> Result<(u64, u32), Error> {
        let free = self.geo.block_count - self.used;
        let reserve = if self.privileged { 0 } else { self.reserve };
        if free <= reserve {
            return Err(Error::NoSpace);
        }
        let cap = (free - reserve).min(MAX_RUN as u64) as u32;
        let want = want.min(cap).max(1);
        let (s, l) = self.bitmap.find_run(want, self.geo.data_start).ok_or(Error::NoSpace)?;
        for b in s..s + l as u64 {
            self.bitmap.set(b);
        }
        self.used += l as u64;
        if let Some(u) = self.undo.as_mut() {
            u.push((s, l));
        }
        Ok((s, l))
    }

    /// Hold `blocks` free blocks for swap, all or none, always leaving the delete reserve. Next-fit runs of at most `MAX_RUN`.
    pub fn hold(&mut self, blocks: u64) -> Result<(), Error> {
        debug_assert!(self.bitmap.held().is_empty());
        let free = self.geo.block_count - self.used;
        if blocks > free.saturating_sub(self.reserve) {
            return Err(Error::NoSpace);
        }
        let mut runs: Vec<(u64, u32)> = Vec::new();
        let mut left = blocks;
        while left > 0 {
            let want = left.min(MAX_RUN as u64) as u32;
            let Some((s, l)) = self.bitmap.find_run(want, self.geo.data_start) else {
                for (s, l) in runs {
                    for b in s..s + l as u64 {
                        self.bitmap.clear(b);
                    }
                    self.used -= l as u64;
                }
                return Err(Error::NoSpace);
            };
            for b in s..s + l as u64 {
                self.bitmap.set(b);
            }
            self.used += l as u64;
            runs.push((s, l));
            left -= l as u64;
        }
        self.bitmap.set_held(runs, MAX_RUN);
        Ok(())
    }

    /// Give back every held block; returns the runs, each at most `MAX_RUN`, for the device to discard.
    pub fn unhold(&mut self) -> Vec<(u64, u32)> {
        let runs = self.bitmap.take_held();
        for &(s, n) in &runs {
            for b in s..s + n as u64 {
                if self.bitmap.clear(b) {
                    self.used -= 1;
                }
            }
        }
        runs
    }

    /// `born` is the generation that wrote the run. The open transaction's blocks are freed at once.
    /// A committed run a snapshot still names goes to the dead list (`versioned` only). Any other waits until the commit that stops naming it.
    pub fn release(&mut self, start: u64, n: u32, born: u64, versioned: bool) {
        if n == 0 {
            return;
        }
        let txn = self.txn_gen();
        if born == txn {
            for b in start..start + n as u64 {
                self.bitmap.clear(b);
            }
            self.used -= n as u64;
        } else if versioned && snap::held(&self.snaps, born, txn) {
            self.push_dead(DeadEnt { disk_blk: start, nblocks: n, born, died: txn });
        } else {
            self.pending.push((start, n));
            self.pending_total += n as u64;
        }
    }

    fn push_dead(&mut self, e: DeadEnt) {
        if self.dead.len() > self.dead_base {
            let last = self.dead.len() - 1;
            if self.dead[last].continues_with(&e) {
                self.dead[last].nblocks += e.nblocks;
                self.dead_from = self.dead_from.min(last);
                return;
            }
        }
        self.dead_from = self.dead_from.min(self.dead.len());
        self.dead.push(e);
    }

    /// Drop the open transaction and give back every block it allocated.
    /// Nothing of it reached the disk bitmap or the superblock, so the in-memory map returns to the committed one.
    pub fn rollback_txn(&mut self) {
        if let Some(runs) = self.undo.as_mut() {
            for (s, l) in core::mem::take(runs) {
                for b in s..s + l as u64 {
                    if !self.bitmap.is_held(b) && self.bitmap.clear(b) {
                        self.used -= 1;
                    }
                }
            }
        }
        self.pending.clear();
        self.pending_total = 0;
        self.dead.truncate(self.dead_base);
        self.dead_from = usize::MAX;
    }

    /// Free the deferred runs once the superblock that stops naming them is durable.
    /// Returns them sorted, adjacent runs merged up to `MAX_RUN`, for the device to discard.
    pub fn apply_pending(&mut self) -> Vec<(u64, u32)> {
        let mut p = core::mem::take(&mut self.pending);
        for &(s, n) in &p {
            for b in s..s + n as u64 {
                self.bitmap.clear(b);
            }
            self.used -= n as u64;
        }
        self.pending_total = 0;
        p.sort_unstable();
        let mut runs: Vec<(u64, u32)> = Vec::with_capacity(p.len());
        for (s, n) in p {
            match runs.last_mut() {
                Some(r) if r.0 + r.1 as u64 == s && r.1 + n <= MAX_RUN => r.1 += n,
                _ => runs.push((s, n)),
            }
        }
        runs
    }
}
