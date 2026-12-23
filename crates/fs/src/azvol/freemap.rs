// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One bit per volume block, in `bitmap_start..+bitmap_blocks`. Each block is `4092` bytes of bits plus a crc32c trailer.
//! A cache of the trees, not the source of truth. Rebuilt at mount (`Volume::mount`) on a bad checksum or a `used_blocks` mismatch.
//! No journal. Commit keeps the stored map a SUPERSET of the live blocks: allocations hit disk before the superblock that names them, frees after.
//! Runs held for swap are set in memory and never stored, so a power cut frees them.

use alloc::collections::BTreeSet;
use alloc::vec;
use alloc::vec::Vec;

use super::crc32c::crc32c;
use super::layout::{rd32, wr32, Geometry, BITMAP_BITS_PER_BLOCK, BITMAP_PAYLOAD};

pub struct FreeMap {
    bits: Vec<u8>,
    blocks: u64,
    hint: u64,
    dirty: BTreeSet<u64>,
    held: Vec<(u64, u32)>,
}

impl FreeMap {
    /// All blocks free, nothing dirty.
    pub fn new(geo: &Geometry) -> FreeMap {
        FreeMap {
            bits: vec![0u8; geo.bitmap_blocks as usize * BITMAP_PAYLOAD],
            blocks: geo.block_count,
            hint: geo.data_start,
            dirty: BTreeSet::new(),
            held: Vec::new(),
        }
    }

    /// Runs `(first block, blocks)` held for swap, ascending and disjoint.
    pub fn held(&self) -> &[(u64, u32)] {
        &self.held
    }

    pub fn held_count(&self) -> u64 {
        self.held.iter().map(|&(_, n)| n as u64).sum()
    }

    pub fn is_held(&self, b: u64) -> bool {
        let i = self.held.partition_point(|&(s, n)| s + n as u64 <= b);
        self.held.get(i).is_some_and(|&(s, _)| s <= b)
    }

    pub(super) fn set_held(&mut self, mut runs: Vec<(u64, u32)>, max_run: u32) {
        runs.sort_unstable();
        self.held.clear();
        for (s, n) in runs {
            match self.held.last_mut() {
                Some(r) if r.0 + r.1 as u64 == s && r.1 + n <= max_run => r.1 += n,
                _ => self.held.push((s, n)),
            }
        }
    }

    pub(super) fn take_held(&mut self) -> Vec<(u64, u32)> {
        core::mem::take(&mut self.held)
    }

    pub fn set_static(&mut self, geo: &Geometry) {
        for b in 0..geo.data_start {
            self.bits[(b / 8) as usize] |= 1 << (b % 8);
        }
    }

    pub fn is_set(&self, b: u64) -> bool {
        b < self.blocks && self.bits[(b / 8) as usize] & (1 << (b % 8)) != 0
    }

    /// Set the bit; returns whether it was clear before.
    pub fn set(&mut self, b: u64) -> bool {
        if b >= self.blocks {
            return false;
        }
        let m = 1u8 << (b % 8);
        let i = (b / 8) as usize;
        let was_clear = self.bits[i] & m == 0;
        self.bits[i] |= m;
        self.dirty.insert(b / BITMAP_BITS_PER_BLOCK);
        was_clear
    }

    /// Clear the bit; returns whether it was set before.
    pub fn clear(&mut self, b: u64) -> bool {
        if b >= self.blocks {
            return false;
        }
        let m = 1u8 << (b % 8);
        let i = (b / 8) as usize;
        let was_set = self.bits[i] & m != 0;
        self.bits[i] &= !m;
        self.dirty.insert(b / BITMAP_BITS_PER_BLOCK);
        was_set
    }

    pub fn count(&self) -> u64 {
        self.bits.iter().map(|b| b.count_ones() as u64).sum()
    }

    /// First free run at or after the hint, wrapping to `data_start`, at most `want` long. Not marked.
    pub fn find_run(&mut self, want: u32, data_start: u64) -> Option<(u64, u32)> {
        let start = if self.hint >= data_start && self.hint < self.blocks { self.hint } else { data_start };
        let (a, b) = (start, self.blocks);
        if let Some(r) = self.scan(a, b, want) {
            self.hint = r.0 + r.1 as u64;
            return Some(r);
        }
        if let Some(r) = self.scan(data_start, start, want) {
            self.hint = r.0 + r.1 as u64;
            return Some(r);
        }
        None
    }

    fn scan(&self, lo: u64, hi: u64, want: u32) -> Option<(u64, u32)> {
        let mut b = lo;
        while b < hi {
            if self.bits[(b / 8) as usize] == 0xFF && b % 8 == 0 {
                b += 8;
                continue;
            }
            if self.is_set(b) {
                b += 1;
                continue;
            }
            let s = b;
            while b < hi && (b - s) < want as u64 && !self.is_set(b) {
                b += 1;
            }
            return Some((s, (b - s) as u32));
        }
        None
    }

    /// Bitmap blocks changed since the last call, in order.
    pub fn take_dirty(&mut self) -> Vec<u64> {
        let v: Vec<u64> = self.dirty.iter().copied().collect();
        self.dirty.clear();
        v
    }

    pub fn mark_all_dirty(&mut self, geo: &Geometry) {
        for i in 0..geo.bitmap_blocks {
            self.dirty.insert(i);
        }
    }

    /// Serialise bitmap block `idx` into `out` (`BLOCK_SIZE` bytes), held runs written free.
    pub fn encode_block(&self, idx: u64, out: &mut [u8]) {
        let o = idx as usize * BITMAP_PAYLOAD;
        out[..BITMAP_PAYLOAD].copy_from_slice(&self.bits[o..o + BITMAP_PAYLOAD]);
        let (lo, hi) = (idx * BITMAP_BITS_PER_BLOCK, (idx + 1) * BITMAP_BITS_PER_BLOCK);
        let first = self.held.partition_point(|&(s, n)| s + n as u64 <= lo);
        for &(s, n) in self.held[first..].iter().take_while(|&&(s, _)| s < hi) {
            for b in s.max(lo)..(s + n as u64).min(hi) {
                out[((b - lo) / 8) as usize] &= !(1u8 << (b % 8));
            }
        }
        let crc = crc32c(&out[..BITMAP_PAYLOAD]);
        wr32(out, BITMAP_PAYLOAD, crc);
    }

    /// Load bitmap block `idx`. False if its checksum is bad.
    pub fn decode_block(&mut self, idx: u64, data: &[u8]) -> bool {
        if rd32(data, BITMAP_PAYLOAD) != crc32c(&data[..BITMAP_PAYLOAD]) {
            return false;
        }
        let o = idx as usize * BITMAP_PAYLOAD;
        self.bits[o..o + BITMAP_PAYLOAD].copy_from_slice(&data[..BITMAP_PAYLOAD]);
        true
    }

    /// True if no bit at or beyond the volume end is set.
    pub fn padding_clean(&self) -> bool {
        let mut b = self.blocks;
        while b < self.bits.len() as u64 * 8 {
            if self.bits[(b / 8) as usize] & (1 << (b % 8)) != 0 {
                return false;
            }
            b += 1;
        }
        true
    }

    pub fn union_with(&mut self, other: &FreeMap) {
        for (a, b) in self.bits.iter_mut().zip(other.bits.iter()) {
            *a |= *b;
        }
    }

    /// Blocks set in `self` and clear in `other` (and the reverse count).
    pub fn diff(&self, other: &FreeMap) -> (u64, u64) {
        let (mut only_self, mut only_other) = (0u64, 0u64);
        for (a, b) in self.bits.iter().zip(other.bits.iter()) {
            only_self += (a & !b).count_ones() as u64;
            only_other += (b & !a).count_ones() as u64;
        }
        (only_self, only_other)
    }
}
