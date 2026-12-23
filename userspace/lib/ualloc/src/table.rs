// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The mappings of a heap, sorted by base. The table starts inline and moves to mappings of its own as it fills, doubling, and back when it empties, so no allocation fails for want of an entry.
//! Its mappings are not entries: a pointer into them is no chunk.

use core::mem::size_of;

use crate::engine::Sys;

#[derive(Clone, Copy)]
pub struct Map {
    pub base: usize,
    pub len: usize,
    pub class: u8,
}

pub struct Table<const N: usize> {
    inline: [Map; N],
    /// The table's own mapping once the inline entries are outgrown (0 = inline) and its length in bytes.
    ext: usize,
    ext_len: usize,
    used: usize,
    mappings: u32,
}

impl<const N: usize> Table<N> {
    pub const fn new() -> Self {
        Table { inline: [Map { base: 0, len: 0, class: 0 }; N], ext: 0, ext_len: 0, used: 0, mappings: 0 }
    }

    /// Mappings made for the table itself.
    pub fn mappings(&self) -> u32 {
        self.mappings
    }

    fn entries(&self) -> &[Map] {
        if self.ext == 0 {
            return &self.inline[..self.used];
        }
        // SAFETY: `ext` is a live mapping of `ext_len` bytes made by `resize`, zeroed and written only through `store`; `used` never exceeds its capacity.
        unsafe { core::slice::from_raw_parts(self.ext as *const Map, self.used) }
    }

    /// Every entry of the storage, used or not.
    fn store(&mut self) -> &mut [Map] {
        if self.ext == 0 {
            return &mut self.inline;
        }
        // SAFETY: as `entries`.
        unsafe { core::slice::from_raw_parts_mut(self.ext as *mut Map, self.ext_len / size_of::<Map>()) }
    }

    fn capacity(&self) -> usize {
        if self.ext == 0 {
            N
        } else {
            self.ext_len / size_of::<Map>()
        }
    }

    pub fn get(&self, i: usize) -> Map {
        self.entries()[i]
    }

    /// Index of the mapping holding `a`.
    pub fn find(&self, a: usize) -> Option<usize> {
        let t = self.entries();
        let i = t.partition_point(|m| m.base <= a);
        let m = t[i.checked_sub(1)?];
        (a < m.base + m.len).then_some(i - 1)
    }

    /// Room for one more entry, growing the table when it is full.
    #[cfg(not(feature = "table-fixed-canary"))]
    pub fn reserve<S: Sys>(&mut self, sys: &mut S) -> bool {
        let cap = self.capacity();
        self.used < cap || self.resize(sys, cap.saturating_mul(2).max(S::PAGE / size_of::<Map>()))
    }

    #[cfg(feature = "table-fixed-canary")]
    pub fn reserve<S: Sys>(&mut self, _: &mut S) -> bool {
        self.used < self.capacity()
    }

    /// Move the table to a mapping of at least `want` entries; the old mapping goes back.
    fn resize<S: Sys>(&mut self, sys: &mut S, want: usize) -> bool {
        let Some(bytes) = want.checked_mul(size_of::<Map>()).and_then(|b| b.checked_add(S::PAGE - 1)) else { return false };
        let bytes = bytes & !(S::PAGE - 1);
        let Some(base) = sys.map(bytes) else { return false };
        self.mappings += 1;
        let n = self.used;
        // SAFETY: `base` is a fresh mapping of `bytes >= want * size_of::<Map>()` zeroed bytes, and `want >= n`.
        let fresh = unsafe { core::slice::from_raw_parts_mut(base as *mut Map, bytes / size_of::<Map>()) };
        fresh[..n].copy_from_slice(self.entries());
        let (old, old_len) = (self.ext, self.ext_len);
        self.ext = base;
        self.ext_len = bytes;
        if old != 0 {
            sys.unmap(old, old_len);
        }
        true
    }

    /// `reserve` made room for the entry.
    pub fn insert(&mut self, m: Map) {
        let n = self.used;
        let i = self.entries().partition_point(|x| x.base < m.base);
        let t = self.store();
        t.copy_within(i..n, i + 1);
        t[i] = m;
        self.used = n + 1;
    }

    pub fn remove<S: Sys>(&mut self, sys: &mut S, i: usize) {
        let n = self.used;
        self.store().copy_within(i + 1..n, i);
        self.used = n - 1;
        self.shrink(sys);
    }

    /// A table a quarter full gives half its mapping back, and the inline entries take over when they fit.
    fn shrink<S: Sys>(&mut self, sys: &mut S) {
        let n = self.used;
        if self.ext == 0 || n * 4 > self.capacity() {
            return;
        }
        if n * 2 <= N {
            let (old, old_len) = (self.ext, self.ext_len);
            // SAFETY: `old` is the live mapping `entries` reads; `n` entries of it are in use.
            let used = unsafe { core::slice::from_raw_parts(old as *const Map, n) };
            self.inline[..n].copy_from_slice(used);
            self.ext = 0;
            self.ext_len = 0;
            sys.unmap(old, old_len);
        } else if (n * 2 * size_of::<Map>()).div_ceil(S::PAGE) * S::PAGE < self.ext_len {
            let _ = self.resize(sys, n * 2);
        }
    }
}
