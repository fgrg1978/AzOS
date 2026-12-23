// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Four generations, 2 bits a page, from `Mmu::harvest_accessed`. Age 0 was used since the last pass. [`OLDEST`] has been idle for three or more. A first sighting is [`FIRST_IDLE`] when Accessed is clear, else 0. No Accessed bit ages every page to [`OLDEST`] and the walk is address order.
//! [`AgeTable::mark_incompressible`] holds `Packed::Skip` out until a pass sees the page accessed. The table takes its records from the page allocator, sized from the RAM ([`chunks_for`]) up to the ceiling `MM_AGING_CHUNKS`; chunks past its capacity are never offered. Only the reclaim task touches the table.

pub const WINDOW: usize = 64;

pub const WINDOW_SHIFT: u32 = 6;

pub const GENS: u8 = 4;

pub const OLDEST: u8 = GENS - 1;

pub const FIRST_IDLE: u8 = GENS - 2;

pub const ENABLED: bool = azos_limits::MM_RECLAIM_COMPRESS;

/// The most records the table may take (Kconfig `MM_AGING_CHUNKS`); 0 without reclaim.
pub const CEILING: usize = if ENABLED { azos_limits::MM_AGING_CHUNKS } else { 0 };

/// Fewest records a table asks for, however little RAM there is.
pub const FLOOR: usize = 256;

/// Records per window of RAM: one when every page of a window is resident, twice that for windows half used.
pub const SLACK: usize = 2;

/// Records for `ram_pages` of RAM, at least [`FLOOR`] and never past `ceiling`.
pub const fn chunks_for(ram_pages: usize, ceiling: usize) -> usize {
    let want = if cfg!(feature = "age-table-fixed-canary") { FLOOR } else { ram_pages.div_ceil(WINDOW).saturating_mul(SLACK) };
    let want = if want < FLOOR { FLOOR } else { want };
    if want < ceiling { want } else { ceiling }
}

#[derive(Clone, Copy)]
pub struct Chunk {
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
    pub const EMPTY: Chunk = Chunk { space: 0, a1: 0, a0: 0, valid: 0, skip: 0, chunk: 0, owner: 0, visited: false };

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
    /// Not offered until the table has room (its capacity, at most `MM_AGING_CHUNKS`).
    pub overflow: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cursor {
    /// Generations already walked. The walk is at age `OLDEST - level`.
    level: u8,
    idx: usize,
    bit: u32,
}

/// Where the records live: a slice the owner keeps, or frames the table took.
enum Records {
    Borrowed(&'static mut [Chunk]),
    Frames(crate::pmm::FrameRecords<Chunk>),
}

impl core::ops::Deref for Records {
    type Target = [Chunk];

    fn deref(&self) -> &[Chunk] {
        match self {
            Records::Borrowed(s) => s,
            Records::Frames(f) => f.as_slice(),
        }
    }
}

impl core::ops::DerefMut for Records {
    fn deref_mut(&mut self) -> &mut [Chunk] {
        match self {
            Records::Borrowed(s) => s,
            Records::Frames(f) => f.as_mut_slice(),
        }
    }
}

pub struct AgeTable {
    chunks: Records,
    len: usize,
    /// Chunks first seen in this pass, sorted, right after the `len` sorted ones. `end` merges them in.
    pend: usize,
    overflow: u32,
    /// This pass already tried to take the frames.
    tried: bool,
}

impl AgeTable {
    /// Without records: the first pass takes them ([`Self::reserve`]).
    pub const fn new() -> Self {
        Self { chunks: Records::Borrowed(&mut []), len: 0, pend: 0, overflow: 0, tried: false }
    }

    /// A table over `store`, which it never gives back.
    pub fn from_store(store: &'static mut [Chunk]) -> Self {
        Self { chunks: Records::Borrowed(store), len: 0, pend: 0, overflow: 0, tried: true }
    }

    /// Take the records from the page allocator, [`chunks_for`] the RAM, once; frames the allocator cannot give in one run are asked again at half the size down to [`FLOOR`]. The capacity in chunks, 0 when none was taken.
    pub fn reserve(&mut self) -> usize {
        self.tried = true;
        if !self.chunks.is_empty() || CEILING == 0 {
            return self.chunks.len();
        }
        let floor = FLOOR.min(CEILING);
        let mut n = chunks_for(crate::pmm::total_pages(), CEILING);
        while n >= floor {
            if let Ok(frames) = crate::pmm::FrameRecords::new(n, Chunk::EMPTY) {
                self.chunks = Records::Frames(frames);
                return n;
            }
            n /= 2;
        }
        0
    }

    #[inline]
    fn ensure(&mut self) {
        if self.chunks.is_empty() && !self.tried {
            self.reserve();
        }
    }

    /// Records the table can hold.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.chunks.len()
    }

    fn find(&self, space: usize, chunk: u32) -> Result<usize, usize> {
        self.chunks[..self.len].binary_search_by(|c| (c.space, c.chunk).cmp(&(space, chunk)))
    }

    /// The record of `(space, chunk)`, in the table or among the chunks of this pass; `Err`: where it would go among the latter.
    fn lookup(&self, space: usize, chunk: u32) -> Result<usize, usize> {
        match self.find(space, chunk) {
            Ok(i) => Ok(i),
            Err(_) => {
                let new = &self.chunks[self.len..self.len + self.pend];
                new.binary_search_by(|c| (c.space, c.chunk).cmp(&(space, chunk))).map(|i| self.len + i)
            }
        }
    }

    /// Fold the chunks of the pass into the sorted ones. From the back: each run of new chunks that falls into one gap of the old ones is moved there with a single rotation, so a pass costs a rotation per gap and not a shift per chunk.
    fn merge_pending(&mut self) {
        let mut a = self.len;
        let mut b = self.pend;
        let total = self.len + self.pend;
        while b > 0 {
            let key = |c: &Chunk| (c.space, c.chunk);
            let last = key(&self.chunks[a + b - 1]);
            let pos = self.chunks[..a].partition_point(|c| key(c) < last);
            let group = if pos == 0 {
                b
            } else {
                let floor = key(&self.chunks[pos - 1]);
                b - self.chunks[a..a + b].partition_point(|c| key(c) < floor)
            };
            // [old tail | new before the group | group] becomes [new before the group | group | old tail].
            let end = a + b;
            let from = a - pos;
            if from != 0 {
                self.chunks[pos..end].rotate_left(from);
            }
            a = pos;
            b -= group;
        }
        self.len = total;
        self.pend = 0;
    }

    pub fn begin(&mut self, owner: usize) {
        self.merge_pending();
        self.tried = !self.chunks.is_empty();
        self.ensure();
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
        self.ensure();
        let resident = resident & scope;
        let accessed = accessed & resident;
        let i = match self.lookup(space, chunk) {
            Ok(i) => i,
            Err(_) if resident == 0 => return true,
            Err(_) if self.len + self.pend == self.chunks.len() => {
                self.overflow = self.overflow.saturating_add(1);
                return false;
            }
            Err(at) => {
                // A pass walks a space in address order, so a new chunk is nearly always the last of the pass.
                let at = self.len + at;
                let end = self.len + self.pend;
                self.chunks.copy_within(at..end, at + 1);
                self.chunks[at] = Chunk { space, chunk, ..Chunk::EMPTY };
                self.pend += 1;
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
        self.merge_pending();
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
        self.merge_pending();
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

    /// How idle the pages of `owner` are: each tracked page counts its age, a page skipped as incompressible counts none.
    #[must_use]
    pub fn coldness(&self, owner: usize) -> u64 {
        let tag = owner_tag(owner);
        let mut sum = 0u64;
        for c in self.chunks[..self.len].iter().filter(|c| c.owner == tag) {
            for age in 1..GENS {
                sum += u64::from(age) * u64::from((c.of_age(age) & c.valid & !c.skip).count_ones());
            }
        }
        sum
    }

    /// Fill the score of each `(key, score)` with its owner's [`coldness`](Self::coldness) and order them coldest first. Equal
    /// scores keep their order.
    pub fn coldest_first<K: Copy>(&self, keys: &mut [(K, u64)], owner: impl Fn(K) -> usize) {
        for k in keys.iter_mut() {
            k.1 = self.coldness(owner(k.0));
        }
        for i in 1..keys.len() {
            let k = keys[i];
            let mut j = i;
            while j > 0 && keys[j - 1].1 < k.1 {
                keys[j] = keys[j - 1];
                j -= 1;
            }
            keys[j] = k;
        }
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
        let i = self.lookup(space, chunk).ok()?;
        Some((i, 1u64 << (page & (WINDOW - 1))))
    }
}

impl Default for AgeTable {
    fn default() -> Self {
        Self::new()
    }
}

/// Slots are far below 65536.
fn owner_tag(owner: usize) -> u16 {
    u16::try_from(owner).unwrap_or(u16::MAX)
}
