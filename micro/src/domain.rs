// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Regions a task's PMP entries admit. There is no MMU, so anon memory is carved at boot.
//! Contig is a power of two aligned to its size, which makes it one NAPOT entry.
//! A domain that does not fit in `MICRO_TASK_PMP_ENTRIES` is refused at boot.

use crate::pmp_core::{self, PmpEntry};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Anon,
    Phys,
    Contig,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Region {
    pub base: usize,
    pub size: usize,
    /// `pmp_core::{R, W, X}` bits.
    pub perm: u8,
    pub kind: Kind,
}

impl Region {
    pub const fn end(&self) -> usize {
        self.base.wrapping_add(self.size)
    }

    /// `[addr, addr + len)` lies inside, and `need` is covered by the rights.
    /// An empty range only needs its start inside.
    pub fn admits(&self, addr: usize, len: usize, need: u8) -> bool {
        let (Some(end), Some(region_end)) = (addr.checked_add(len), self.base.checked_add(self.size)) else {
            return false;
        };
        self.perm & need == need && addr >= self.base && end <= region_end
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DomainError {
    /// Unaligned, empty, wrapped, or write without read. The hart cannot express it.
    Unencodable,
    NoEntries,
    TooMany,
}

/// The table holds 16. Eight regions at one entry each already fill `MICRO_TASK_PMP_ENTRIES`.
pub const MAX_REGIONS: usize = 16;

#[derive(Clone, Copy, Debug)]
pub struct Domain {
    regions: [Option<Region>; MAX_REGIONS],
    n: usize,
    used: usize,
    budget: usize,
    grain_log2: u32,
}

impl Domain {
    /// Empty domain. `budget` is the PMP entries it may spend. Granularity is `1 << grain_log2`.
    pub const fn new(budget: usize, grain_log2: u32) -> Self {
        Self { regions: [None; MAX_REGIONS], n: 0, used: 0, budget, grain_log2 }
    }

    /// A refusal changes nothing.
    pub fn add(&mut self, region: Region) -> Result<(), DomainError> {
        if self.n >= MAX_REGIONS {
            return Err(DomainError::TooMany);
        }
        let cost = pmp_core::entries_needed(region.base, region.size, region.perm, self.grain_log2)
            .ok_or(DomainError::Unencodable)?;
        if self.used + cost > self.budget {
            return Err(DomainError::NoEntries);
        }
        self.regions[self.n] = Some(region);
        self.n += 1;
        self.used += cost;
        Ok(())
    }

    pub fn regions(&self) -> impl Iterator<Item = &Region> {
        self.regions[..self.n].iter().flatten()
    }

    pub fn entries_used(&self) -> usize {
        self.used
    }

    /// The whole range has to lie in one region. Adjacent regions do not cover a copy that crosses the seam.
    pub fn admits(&self, addr: usize, len: usize, need: u8) -> bool {
        self.regions().any(|r| r.admits(addr, len, need))
    }

    /// Entries written from index 0. `out` has to hold [`Self::entries_used`].
    pub fn encode(&self, out: &mut [PmpEntry]) -> usize {
        let mut i = 0;
        for r in self.regions() {
            // `add` already accepted this region, so it still encodes.
            if let Some(c) = pmp_core::region(r.base, r.size, r.perm, self.grain_log2) {
                for e in c.entries() {
                    out[i] = *e;
                    i += 1;
                }
            }
        }
        i
    }
}

/// Bump allocator for the boot pools. Nothing is returned.
/// A dead task's region is cleared and left where it is.
#[derive(Clone, Copy, Debug)]
pub struct Pool {
    next: usize,
    end: usize,
}

impl Pool {
    pub const fn new(start: usize, end: usize) -> Self {
        Self { next: start, end }
    }

    /// `align` is a power of two. `None` leaves the pool as it was.
    pub fn alloc(&mut self, size: usize, align: usize) -> Option<usize> {
        let base = self.next.checked_add(align - 1)? & !(align - 1);
        let end = base.checked_add(size)?;
        if end > self.end {
            return None;
        }
        self.next = end;
        Some(base)
    }

    pub fn left(&self) -> usize {
        self.end - self.next
    }
}

/// Round `n` up to one PMP granule, `1 << grain_log2`.
pub const fn round_up(n: usize, grain_log2: u32) -> usize {
    let g = 1usize << grain_log2;
    (n + g - 1) & !(g - 1)
}

/// Next power of two, and at least one granule, so the block is a single NAPOT entry. `kb` is KiB.
pub const fn contig_size(kb: usize, grain_log2: u32) -> usize {
    let want = kb * 1024;
    let want = if want < (1 << grain_log2) { 1 << grain_log2 } else { want };
    want.next_power_of_two()
}
