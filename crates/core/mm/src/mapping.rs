// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Sorted, non-overlapping. Never executable. `PROT_NONE` is not a mapping.
//! Anonymous neighbours fold. File, shared-object and physical mappings do not: the page cache counts mappings, so a split would be counted once. A physical range is inherited only when `inherit` is set.

use azos_arch_api::{MemType, PAGE_SHIFT};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Backing {
    /// Zero-filled on first touch.
    Anon { obj: usize },
    /// Shared pages are the cache's frames. A private mapping holds its own copies.
    File { obj: u32, shared: bool },
    /// The object's own frames, mapped when the mapping was made. `scratch`: a loan's own page (its
    /// kernel address), what the holder touches once the lender took the object back; 0 for no loan.
    Obj { obj: u32, scratch: usize },
    /// `off` is the frame number of `start`. `inherit`: a fork gives the child the same range, shared.
    Phys { mem: MemType, inherit: bool },
}

/// `start` and `end` are page-aligned. `end` is exclusive.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Mapping {
    pub start: usize,
    pub end: usize,
    /// Installed pages are mapped writable. Read is always granted.
    pub write: bool,
    pub backing: Backing,
    /// The object's page that `start` is.
    pub off: usize,
    /// The lease a private file mapping reads the cache under, or [`NO_LEASE`].
    pub lease: u32,
}

/// A mapping with no lease to ask.
pub const NO_LEASE: u32 = u32::MAX;

/// What the lease hook is asked about a private file mapping's lease: is it alive, does one more mapping hold it, does one mapping let go.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LeaseOp {
    Alive,
    Take,
    Drop,
}

impl Mapping {
    pub const fn anon(start: usize, end: usize, write: bool, obj: usize, off: usize) -> Self {
        Mapping { start, end, write, backing: Backing::Anon { obj }, off, lease: NO_LEASE }
    }

    pub const fn file(start: usize, end: usize, write: bool, shared: bool, obj: u32, off: usize) -> Self {
        Mapping { start, end, write, backing: Backing::File { obj, shared }, off, lease: NO_LEASE }
    }

    /// A private file mapping's pages are copied from the cache only while `lease` is alive.
    pub const fn leased(self, lease: u32) -> Self {
        Mapping { lease, ..self }
    }

    /// Write permission lives on the object's holder (`MemHolder::map_write`), not here.
    pub const fn obj(start: usize, end: usize, obj: u32, off: usize) -> Self {
        Mapping { start, end, write: false, backing: Backing::Obj { obj, scratch: 0 }, off, lease: NO_LEASE }
    }

    /// [`Mapping::obj`] of an object another Domain can take back.
    pub const fn loan(start: usize, end: usize, obj: u32, scratch: usize) -> Self {
        Mapping { backing: Backing::Obj { obj, scratch }, ..Mapping::obj(start, end, obj, 0) }
    }

    /// The physical range `[pa, pa + len)` at `start`: `off` is its frame number.
    pub const fn phys(start: usize, end: usize, write: bool, pa: usize, mem: MemType, inherit: bool) -> Self {
        Mapping { start, end, write, backing: Backing::Phys { mem, inherit }, off: pa >> PAGE_SHIFT, lease: NO_LEASE }
    }

    #[inline(always)]
    pub const fn anon_obj(&self) -> Option<usize> {
        match self.backing {
            Backing::Anon { obj } => Some(obj),
            Backing::File { .. } | Backing::Obj { .. } | Backing::Phys { .. } => None,
        }
    }

    /// Another owner's frames: this space maps them and never frees them.
    #[inline(always)]
    pub const fn maps_shared_frames(&self) -> bool {
        matches!(self.backing, Backing::File { shared: true, .. } | Backing::Obj { .. } | Backing::Phys { .. })
    }

    /// Own memory is cloned. Of other owners' frames, only a physical range that says so.
    /// Canary `phys-inherit-ignored-canary`: a range does the opposite of what it says.
    #[inline(always)]
    pub const fn inherited(&self) -> bool {
        self.charged()
            || match self.backing {
                Backing::Phys { inherit, .. } => inherit != cfg!(feature = "phys-inherit-ignored-canary"),
                _ => false,
            }
    }

    /// Shared mappings are not the task's memory, so they are neither charged nor discharged.
    pub const fn charged(&self) -> bool {
        !self.maps_shared_frames()
    }

    const EMPTY: Mapping = Mapping::anon(0, 0, false, 0, 0);

    pub fn pages(&self) -> usize {
        (self.end - self.start) >> PAGE_SHIFT
    }

    #[inline(always)]
    pub fn page_index(&self, va: usize) -> usize {
        self.off + ((va - self.start) >> PAGE_SHIFT)
    }

    /// Next pages of the same anonymous object, same permission. Files never fold.
    fn joins(&self, next: &Mapping) -> bool {
        matches!((self.backing, next.backing), (Backing::Anon { obj: a }, Backing::Anon { obj: b }) if a == b)
            && self.end == next.start
            && self.write == next.write
            && self.off + self.pages() == next.off
    }

    fn clip(&self, s: usize, e: usize) -> Option<Mapping> {
        let a = self.start.max(s);
        let b = self.end.min(e);
        if a >= b {
            return None;
        }
        Some(Mapping { start: a, end: b, off: self.page_index(a), ..*self })
    }

    /// A file piece, a shared object's mapping, or a physical range.
    fn is_whole(&self) -> bool {
        !matches!(self.backing, Backing::Anon { .. })
    }
}

/// A refused change leaves the set untouched.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MapError {
    /// No record for the mapping (or for the split it needs).
    Full,
    /// The new range overlaps a mapping already in the set.
    Overlap,
    /// Empty, inverted or misaligned range.
    Invalid,
    /// The range holds pages the loader sealed: they are not unmapped, remapped or made writable.
    Sealed,
}

/// Ranges sealed per space. The loader seals up to two (an image's `PT_GNU_RELRO`, and its `PT_SYSIMAGE_CALLS`).
pub const SEALS_PER_SPACE: usize = 4;

/// Page ranges no later call may change. Sealed by the loader after the image's bytes are in place, copied to a fork's child, gone with the space.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SealSet {
    n: usize,
    r: [(usize, usize); SEALS_PER_SPACE],
}

impl SealSet {
    pub const fn new() -> Self {
        SealSet { n: 0, r: [(0, 0); SEALS_PER_SPACE] }
    }

    pub fn is_empty(&self) -> bool {
        self.n == 0
    }

    pub fn clear(&mut self) {
        self.n = 0;
    }

    pub fn as_slice(&self) -> &[(usize, usize)] {
        &self.r[..self.n]
    }

    /// `Overlap` on a range that touches one already sealed: a seal is made once.
    pub fn add(&mut self, s: usize, e: usize) -> Result<(), MapError> {
        if !range_ok(s, e) {
            return Err(MapError::Invalid);
        }
        if self.overlaps(s, e) {
            return Err(MapError::Overlap);
        }
        if self.n == SEALS_PER_SPACE {
            return Err(MapError::Full);
        }
        self.r[self.n] = (s, e);
        self.n += 1;
        Ok(())
    }

    /// Canary `seal-ignored-canary`: nothing is sealed.
    pub fn overlaps(&self, s: usize, e: usize) -> bool {
        !cfg!(feature = "seal-ignored-canary") && self.as_slice().iter().any(|&(a, b)| a < e && s < b)
    }
}

impl Default for SealSet {
    fn default() -> Self {
        Self::new()
    }
}

/// Sorted by `start`, never overlapping, adjacent joins folded. At most `N` records.
pub struct MapSet<const N: usize> {
    n: usize,
    r: [Mapping; N],
}

const PAGE_MASK: usize = (1usize << PAGE_SHIFT) - 1;

/// The largest set [`MapSet::find`] scans; a larger one is searched.
pub const SCAN_MAX: usize = 32;

fn range_ok(s: usize, e: usize) -> bool {
    s < e && s & PAGE_MASK == 0 && e & PAGE_MASK == 0
}

impl<const N: usize> MapSet<N> {
    pub const fn new() -> Self {
        MapSet { n: 0, r: [Mapping::EMPTY; N] }
    }

    pub fn len(&self) -> usize {
        self.n
    }

    pub fn is_empty(&self) -> bool {
        self.n == 0
    }

    pub fn as_slice(&self) -> &[Mapping] {
        &self.r[..self.n]
    }

    pub fn clear(&mut self) {
        self.n = 0;
    }

    /// The first mapping ending above `va` is the only candidate. A scan to [`SCAN_MAX`] costs less than a binary search on riscv64 (5 instructions a record, 11 a halving).
    #[inline]
    pub fn find(&self, va: usize) -> Option<&Mapping> {
        let rs = &self.r[..self.n];
        let m = if N <= SCAN_MAX {
            rs.iter().find(|m| va < m.end)
        } else {
            rs.get(rs.partition_point(|m| m.end <= va))
        };
        m.filter(|m| va >= m.start)
    }

    /// The mapping a new one at `va` would continue.
    pub fn ending_at(&self, va: usize) -> Option<&Mapping> {
        let rs = &self.r[..self.n];
        let i = rs.partition_point(|m| m.end < va);
        rs.get(i).filter(|m| m.end == va)
    }

    pub fn naming(&self, obj: usize) -> usize {
        self.r[..self.n].iter().filter(|m| m.anon_obj() == Some(obj)).count()
    }

    pub fn covered_pages(&self, s: usize, e: usize) -> usize {
        let mut n = 0;
        self.for_each_overlap(s, e, |a, b, _| n += (b - a) >> PAGE_SHIFT);
        n
    }

    pub fn reserved_pages(&self) -> usize {
        self.r[..self.n].iter().map(Mapping::pages).sum()
    }

    pub fn charged_pages(&self) -> usize {
        self.r[..self.n].iter().filter(|r| r.charged()).map(Mapping::pages).sum()
    }

    pub fn has_obj(&self, s: usize, e: usize) -> bool {
        self.r[..self.n].iter().any(|r| matches!(r.backing, Backing::Obj { .. }) && r.start < e && s < r.end)
    }

    pub fn has_phys(&self, s: usize, e: usize) -> bool {
        self.r[..self.n].iter().any(|r| matches!(r.backing, Backing::Phys { .. }) && r.start < e && s < r.end)
    }

    pub fn has_whole(&self, s: usize, e: usize) -> bool {
        self.r[..self.n].iter().any(|r| r.is_whole() && r.start < e && s < r.end)
    }

    /// File and shared-object mappings are taken whole or not at all.
    pub fn whole_cut_ok(&self, s: usize, e: usize) -> bool {
        self.r[..self.n]
            .iter()
            .filter(|r| r.is_whole() && r.start < e && s < r.end)
            .all(|r| s <= r.start && r.end <= e)
    }

    pub fn for_each_overlap(&self, s: usize, e: usize, mut f: impl FnMut(usize, usize, &Mapping)) {
        for r in &self.r[..self.n] {
            if let Some(c) = r.clip(s, e) {
                f(c.start, c.end, r);
            }
        }
    }

    pub fn insert(&mut self, m: Mapping) -> Result<(), MapError> {
        if !range_ok(m.start, m.end) {
            return Err(MapError::Invalid);
        }
        let i = self.r[..self.n].partition_point(|r| r.end <= m.start);
        if i < self.n && self.r[i].start < m.end {
            return Err(MapError::Overlap);
        }
        let joins_prev = i > 0 && self.r[i - 1].joins(&m);
        let joins_next = i < self.n && m.joins(&self.r[i]);
        match (joins_prev, joins_next) {
            (true, true) => {
                self.r[i - 1].end = self.r[i].end;
                self.remove_at(i);
            }
            (true, false) => self.r[i - 1].end = m.end,
            (false, true) => {
                let next = &mut self.r[i];
                next.start = m.start;
                next.off = m.off;
            }
            (false, false) => {
                if self.n == N {
                    return Err(MapError::Full);
                }
                self.insert_at(i, m);
            }
        }
        Ok(())
    }

    fn remove_at(&mut self, i: usize) {
        for j in i..self.n - 1 {
            self.r[j] = self.r[j + 1];
        }
        self.n -= 1;
    }

    fn splits_at(&self, addr: usize) -> bool {
        self.r[..self.n].iter().any(|r| r.start < addr && addr < r.end)
    }

    /// `Full`, and nothing changed, when a straddling cut needs a record the set does not have.
    pub fn remove_range(&mut self, s: usize, e: usize) -> Result<usize, MapError> {
        if !range_ok(s, e) {
            return Err(MapError::Invalid);
        }
        let straddles = self.r[..self.n].iter().any(|r| r.start < s && e < r.end);
        if straddles && self.n == N {
            return Err(MapError::Full);
        }
        let mut dropped = 0;
        let mut i = 0;
        while i < self.n {
            let r = self.r[i];
            if r.end <= s || r.start >= e {
                i += 1;
                continue;
            }
            dropped += r.clip(s, e).map_or(0, |c| c.pages());
            match (r.clip(r.start, s), r.clip(e, r.end)) {
                (Some(lo), Some(hi)) => {
                    self.r[i] = lo;
                    self.insert_at(i + 1, hi);
                    i += 2;
                }
                (Some(piece), None) | (None, Some(piece)) => {
                    self.r[i] = piece;
                    i += 1;
                }
                (None, None) => self.remove_at(i),
            }
        }
        Ok(dropped)
    }

    pub fn overlapping(&self, s: usize, e: usize) -> usize {
        self.r[..self.n].iter().filter(|r| r.start < e && s < r.end).count()
    }

    pub fn pop_last(&mut self) -> Option<Mapping> {
        self.n = self.n.checked_sub(1)?;
        Some(self.r[self.n])
    }

    /// Cuts at `s` and `e` take up to two records, checked before anything changes.
    pub fn protect_range(&mut self, s: usize, e: usize, write: bool) -> Result<(), MapError> {
        if !range_ok(s, e) {
            return Err(MapError::Invalid);
        }
        let extra = self.splits_at(s) as usize + self.splits_at(e) as usize;
        if self.n + extra > N {
            return Err(MapError::Full);
        }
        self.split_at(s);
        self.split_at(e);
        for r in self.r[..self.n].iter_mut().filter(|r| r.start >= s && r.end <= e) {
            r.write = write;
        }
        self.coalesce();
        Ok(())
    }

    fn split_at(&mut self, addr: usize) {
        let Some(i) = self.r[..self.n].iter().position(|r| r.start < addr && addr < r.end) else { return };
        let r = self.r[i];
        if let (Some(lo), Some(hi)) = (r.clip(r.start, addr), r.clip(addr, r.end)) {
            self.r[i] = lo;
            self.insert_at(i + 1, hi);
        }
    }

    fn insert_at(&mut self, i: usize, m: Mapping) {
        let mut j = self.n;
        while j > i {
            self.r[j] = self.r[j - 1];
            j -= 1;
        }
        self.r[i] = m;
        self.n += 1;
    }

    fn coalesce(&mut self) {
        let mut i = 0;
        while i + 1 < self.n {
            if self.r[i].joins(&self.r[i + 1]) {
                self.r[i].end = self.r[i + 1].end;
                self.remove_at(i + 1);
            } else {
                i += 1;
            }
        }
    }
}

impl<const N: usize> Default for MapSet<N> {
    fn default() -> Self {
        Self::new()
    }
}
