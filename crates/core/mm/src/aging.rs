// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Four generations, 2 bits a page, from `Mmu::harvest_accessed`. Age 0 was used since the last pass. [`OLDEST`] has been idle for three or more. A first sighting is [`FIRST_IDLE`] when Accessed is clear, else 0. No Accessed bit ages every page to [`OLDEST`] and the walk is address order.
//! [`AgeTable::mark_incompressible`] holds `Packed::Skip` out until a pass sees the page accessed. Chunks past `MM_AGING_CHUNKS` are never offered. Only the reclaim task touches the table.

pub const WINDOW: usize = 64;

pub const WINDOW_SHIFT: u32 = 6;

pub const GENS: u8 = 4;

pub const OLDEST: u8 = GENS - 1;

pub const FIRST_IDLE: u8 = GENS - 2;

pub const ENABLED: bool = azos_limits::MM_RECLAIM_COMPRESS;

pub const CHUNKS: usize = if ENABLED { azos_limits::MM_AGING_CHUNKS } else { 0 };

#[derive(Clone, Copy)]
struct Chunk {
    space: usize,
    /// Planes `a1:a0` hold age `2*a1 + a0` of page `i`.
    a1: u64,
    a0: u64,
    valid: u64,
    skip: u64,
    chunk: u32,
    owner: u16,
    visited: bool,
}

impl Chunk {
    const EMPTY: Chunk = Chunk { space: 0, a1: 0, a0: 0, valid: 0, skip: 0, chunk: 0, owner: 0, visited: false };

    const fn of_age(&self, age: u8) -> u64 {
        match age {
            0 => !self.a1 & !self.a0,
            1 => !self.a1 & self.a0,
            2 => self.a1 & !self.a0,
            _ => self.a1 & self.a0,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tally {
    pub pages: u32,
    pub chunks: u32,
    /// Not offered until the table has room (`MM_AGING_CHUNKS`).
    pub overflow: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cursor {
    /// Generations already walked. The walk is at age `OLDEST - level`.
    level: u8,
    idx: usize,
    bit: u32,
}

pub struct AgeTable<const N: usize> {
    chunks: [Chunk; N],
    len: usize,
    overflow: u32,
}

impl<const N: usize> AgeTable<N> {
    pub const fn new() -> Self {
        Self { chunks: [Chunk::EMPTY; N], len: 0, overflow: 0 }
    }

    fn find(&self, space: usize, chunk: u32) -> Result<usize, usize> {
        self.chunks[..self.len].binary_search_by(|c| (c.space, c.chunk).cmp(&(space, chunk)))
    }

    pub fn begin(&mut self, owner: usize) {
        let owner = owner_tag(owner);
        for c in &mut self.chunks[..self.len] {
            if c.owner == owner {
                c.visited = false;
            }
        }
        self.overflow = 0;
    }

    /// `scope` bit `i` is page `i` of the walked region. `resident` may be taken. `accessed` was used since the last pass. `false`: new chunk, table full, not tracked.
    pub fn observe(&mut self, owner: usize, space: usize, chunk: u32, scope: u64, resident: u64, accessed: u64) -> bool {
        let resident = resident & scope;
        let accessed = accessed & resident;
        let i = match self.find(space, chunk) {
            Ok(i) => i,
            Err(_) if resident == 0 => return true,
            Err(_) if self.len == N => {
                self.overflow = self.overflow.saturating_add(1);
                return false;
            }
            Err(at) => {
                self.chunks.copy_within(at..self.len, at + 1);
                self.chunks[at] = Chunk { space, chunk, ..Chunk::EMPTY };
                self.len += 1;
                at
            }
        };
        let c = &mut self.chunks[i];
        c.owner = owner_tag(owner);
        c.visited = true;
        let seen = c.valid & resident;
        let fresh = resident & !c.valid;
        let gone = scope & !resident;
        let idle_seen = seen & !accessed;
        let idle_fresh = fresh & !accessed;
        // One generation older, saturating at 3, on both planes at once:
        // 00 -> 01 -> 10 -> 11 -> 11.
        let older1 = c.a1 | c.a0;
        let older0 = !c.a0 | c.a1;
        let rewritten = idle_seen | idle_fresh | ((seen | fresh) & accessed) | gone;
        // A page touched, or one that has left, is age 0 (planes clear); a page first seen idle
        // is `FIRST_IDLE` = 2 = `10`.
        const _: () = assert!(FIRST_IDLE == 2);
        c.a1 = (c.a1 & !rewritten) | (older1 & idle_seen) | idle_fresh;
        c.a0 = (c.a0 & !rewritten) | (older0 & idle_seen);
        c.valid = (c.valid & !gone) | fresh;
        c.skip &= !(gone | accessed);
        true
    }

    pub fn end(&mut self, owner: usize) -> Tally {
        let owner = owner_tag(owner);
        let mut tally = Tally { overflow: self.overflow, ..Tally::default() };
        let mut w = 0;
        for r in 0..self.len {
            let c = self.chunks[r];
            if c.owner == owner {
                if !c.visited || c.valid == 0 {
                    continue;
                }
                tally.pages += c.valid.count_ones();
                tally.chunks += 1;
            }
            self.chunks[w] = c;
            w += 1;
        }
        self.len = w;
        tally
    }

    /// A pass closes only its own Domain. A gone, locked, or low-watermark Domain would otherwise sit in the table for good.
    pub fn retain_owners(&mut self, keep: impl Fn(usize) -> bool) -> usize {
        let before = self.len;
        let mut w = 0;
        for r in 0..self.len {
            let c = self.chunks[r];
            if keep(usize::from(c.owner)) {
                self.chunks[w] = c;
                w += 1;
            }
        }
        self.len = w;
        before - w
    }

    /// Oldest first, then by address. The cursor moves past the page, so a page the storm keeps is not offered again. `(space, page number)`.
    pub fn pick(&self, cur: &mut Cursor, wanted: impl Fn(usize) -> bool) -> Option<(usize, usize)> {
        while cur.level < GENS {
            let age = OLDEST - cur.level;
            while cur.idx < self.len {
                let c = &self.chunks[cur.idx];
                if wanted(c.space) {
                    let m = c.of_age(age) & c.valid & !c.skip;
                    let m = if cur.bit >= 64 { 0 } else { m & (u64::MAX << cur.bit) };
                    if m != 0 {
                        let bit = m.trailing_zeros();
                        cur.bit = bit + 1;
                        return Some((c.space, ((c.chunk as usize) << WINDOW_SHIFT) | bit as usize));
                    }
                }
                cur.idx += 1;
                cur.bit = 0;
            }
            cur.level += 1;
            cur.idx = 0;
            cur.bit = 0;
        }
        None
    }

    pub fn evicted(&mut self, space: usize, page: usize) {
        if let Some((i, bit)) = self.locate(space, page) {
            let c = &mut self.chunks[i];
            c.valid &= !bit;
            c.skip &= !bit;
            c.a1 &= !bit;
            c.a0 &= !bit;
        }
    }

    pub fn mark_incompressible(&mut self, space: usize, page: usize) {
        if let Some((i, bit)) = self.locate(space, page) {
            let c = &mut self.chunks[i];
            c.skip |= bit & c.valid;
        }
    }

    #[must_use]
    pub fn age_of(&self, space: usize, page: usize) -> Option<u8> {
        let (i, bit) = self.locate(space, page)?;
        let c = &self.chunks[i];
        (c.valid & bit != 0).then(|| (0..GENS).find(|&a| c.of_age(a) & bit != 0).unwrap_or(0))
    }

    #[must_use]
    pub fn is_incompressible(&self, space: usize, page: usize) -> bool {
        self.locate(space, page).is_some_and(|(i, bit)| self.chunks[i].skip & bit != 0)
    }

    #[must_use]
    pub fn chunks(&self) -> usize {
        self.len
    }

    fn locate(&self, space: usize, page: usize) -> Option<(usize, u64)> {
        let chunk = u32::try_from(page >> WINDOW_SHIFT).ok()?;
        let i = self.find(space, chunk).ok()?;
        Some((i, 1u64 << (page & (WINDOW - 1))))
    }
}

impl<const N: usize> Default for AgeTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Slots are far below 65536.
fn owner_tag(owner: usize) -> u16 {
    u16::try_from(owner).unwrap_or(u16::MAX)
}
