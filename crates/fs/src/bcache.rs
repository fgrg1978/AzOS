// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Shared block cache. The owner locks it and passes the device in. The cache takes neither.
//!
//! Block `b` lives only in set `b & set_mask`. A tag is live while its `gen` matches, so a write-through invalidate is one bump.
//! No block of epoch `e` reaches the device before every older epoch already on its way has been flushed ([`BlockCache::write_line`]).
//! After a checkout a line is clean only if it was not dirtied again (`dseq`). One owner at a time holds a checked-out run.

/// Bytes per device sector. Every block device in the tree speaks 512 B.
pub const SECTOR_BYTES: usize = 512;

pub const MIN_BLOCK: usize = 512;
pub const MAX_BLOCK: usize = 4096;

/// Lines per set of a write-through cache larger than this many lines.
pub const MAX_WAYS: usize = 8;

/// `lba` and buffer lengths are 512 B sectors. A buffer is one block.
/// A [`FLAG_PREFLUSH`] write-back is one request: the flush and the data go out together, with no trip back to the cache.
pub use azos_drv_api::block::{BlockDev, BlockError, FLAG_PREFLUSH};

/// Write-through reaches the device before return and installs nothing on a miss. Write-back dirties a line in the current epoch.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    WriteThrough,
    WriteBack,
}

/// Why [`BlockCache::configure`] refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ConfigError {
    /// Not a power of two in `MIN_BLOCK..=MAX_BLOCK`, or it does not tile the storage into 1..=`LINES` lines.
    BadBlockSize,
    /// Dirty lines would be dropped; `sync` first.
    Dirty,
}

/// Why a cache I/O failed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IoError {
    Io,
    /// The device flush failed. The payload is the device's reason.
    Flush(BlockError),
    /// The block does not map to an LBA, or the buffer is not one block.
    Range,
}

/// Counters. Never reset except by [`BlockCache::reset_stats`].
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct CacheStats {
    pub hits: u32,
    pub misses: u32,
    /// Dirty lines written, by `sync` or by eviction.
    pub writebacks: u32,
    /// Flushes issued to keep epochs ordered. The final flush of `sync` is not counted.
    pub ordering_flushes: u32,
}

#[derive(Clone, Copy)]
struct Tag {
    block: u64,
    epoch: u64,
    last_use: u64,
    /// Live while this equals the cache's `gen`. A stamp, so every block number stays a block number. 0 is never live.
    gen: u32,
    dirty: bool,
    /// Cache `dseq` when this line was last dirtied. See `checkin`.
    dseq: u64,
    /// Older unwritten epoch of `block`. Reads see the newer line. Freed once written, not cleaned.
    shadow: bool,
    /// Shadow parked outside its set. Scans find it. Counted in `naway`.
    away: bool,
    /// A file's bytes, not the volume's structure ([`CacheMut::write_dirty_data`]).
    data: bool,
}

const EMPTY_TAG: Tag = Tag { block: 0, epoch: 0, last_use: 0, gen: 0, dirty: false, dseq: 0, shadow: false, away: false, data: false };

/// What [`BlockCache::write_dirty`] did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Dirty {
    /// The line holds the new contents, dirty in the current epoch. `first` means it was the first dirty line.
    Done { first: bool },
    /// Nothing changed. Write back through this epoch, flush as `checkout_run` says, and retry.
    NeedWriteback(u64),
    /// Nothing changed. Unconfigured, or the buffer is not one block. Write the device directly.
    Uncached,
}

/// Consecutive dirty blocks of one epoch, copied out for the owner to write.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Run {
    pub block: u64,
    pub lba: u64,
    pub blocks: u32,
    /// Sectors to write (`blocks` times sectors per block).
    pub sectors: u32,
    pub epoch: u64,
    /// Flush before the run, then `note_flushed`. An older epoch was written since the last flush.
    pub flush_first: bool,
    /// Cache `dseq` at checkout. A line dirtied after it stays dirty.
    seq: u64,
    /// The first block's line. It may be a shadow parked in another set.
    idx0: usize,
    /// Most blocks the run may take.
    cap: u32,
}

/// `BYTES` of storage and up to `LINES` lines. Operations are [`CacheMut`] over slices, so sizes share one copy.
pub struct BlockCache<const BYTES: usize, const LINES: usize> {
    c: Core,
    tags: [Tag; LINES],
    data: [u8; BYTES],
}

/// Line bookkeeping, independent of the storage size.
struct Core {
    block: usize,
    lines: usize,
    /// Lines per set. `lines` is a multiple of it.
    ways: usize,
    /// Set count minus one. The count is a power of two.
    set_mask: u64,
    /// Live generation. See `Tag::gen`. 0 only while `lines` is 0.
    gen: u32,
    base_lba: u64,
    mode: Mode,
    clock: u64,
    epoch: u64,
    /// Highest epoch [`write_dirty_ahead`](Self::write_dirty_ahead) used. [`barrier`](Self::barrier) closes it with `epoch`.
    ahead: u64,
    /// Bumped by every write and invalidation. See `lookup_miss_token`.
    wseq: u64,
    /// Lowest epoch written since the last flush. `None` when nothing is waiting.
    pending_lo: Option<u64>,
    /// Dirty live lines. Every transition keeps it exact.
    ndirty: usize,
    /// Bumped by every dirtying write and stamped into `Tag::dseq`.
    dseq: u64,
    /// Shadows parked outside their set (`Tag::away`).
    naway: usize,
    stats: CacheStats,
}

impl<const BYTES: usize, const LINES: usize> BlockCache<BYTES, LINES> {
    /// `block`-byte lines in `mode`, base LBA 0. `const` so a `static` can use it.
    /// An invalid `block` yields zero lines and still passes I/O through. `configure` reports the error.
    pub const fn new(block: usize, mode: Mode) -> Self {
        let (lines, ways, set_mask) = geometry(block, mode, BYTES, LINES);
        Self {
            tags: [EMPTY_TAG; LINES],
            data: [0u8; BYTES],
            c: Core {
            block: if lines == 0 { MIN_BLOCK } else { block },
            lines,
            ways,
            set_mask,
            gen: 1,
            base_lba: 0,
            mode,
            clock: 1,
            epoch: 0,
            ahead: 0,
            wseq: 0,
            pending_lo: None,
            ndirty: 0,
            dseq: 0,
            naway: 0,
            stats: CacheStats { hits: 0, misses: 0, writebacks: 0, ordering_flushes: 0 },
            },
        }
    }

    /// All zero. Lookups miss, installs keep nothing, and `read`/`write` answer `Range` until [`configure`](Self::configure).
    /// An all-zero `static` lands in `.bss`.
    pub const fn unconfigured() -> Self {
        Self {
            tags: [EMPTY_TAG; LINES],
            data: [0u8; BYTES],
            c: Core {
            block: 0,
            lines: 0,
            ways: 0,
            set_mask: 0,
            gen: 0,
            base_lba: 0,
            mode: Mode::WriteThrough,
            clock: 0,
            epoch: 0,
            ahead: 0,
            wseq: 0,
            pending_lo: None,
            ndirty: 0,
            dseq: 0,
            naway: 0,
            stats: CacheStats { hits: 0, misses: 0, writebacks: 0, ordering_flushes: 0 },
            },
        }
    }

    /// Operations over this cache.
    #[inline]
    pub fn view(&mut self) -> CacheMut<'_> {
        CacheMut { c: &mut self.c, tags: &mut self.tags, data: &mut self.data }
    }

    /// Read-only view.
    #[inline]
    pub fn get(&self) -> CacheRef<'_> {
        CacheRef { c: &self.c, tags: &self.tags, data: &self.data }
    }

    #[inline]
    pub fn block_size(&self) -> usize { self.get().block_size() }
    #[inline]
    pub fn line_count(&self) -> usize { self.get().line_count() }
    #[inline]
    pub fn ways(&self) -> usize { self.get().ways() }
    #[inline]
    pub fn mode(&self) -> Mode { self.get().mode() }
    #[inline]
    pub fn stats(&self) -> CacheStats { self.get().stats() }
    #[inline]
    pub fn epoch(&self) -> u64 { self.get().epoch() }
    #[inline]
    pub fn top_epoch(&self) -> u64 { self.get().top_epoch() }
    #[inline]
    pub fn dirty_count(&self) -> usize { self.get().dirty_count() }
    #[cfg(test)]
    #[inline]
    pub fn dirty_scan(&self) -> usize { self.get().dirty_scan() }
    #[inline]
    pub fn oldest_dirty_epoch(&self) -> Option<u64> { self.get().oldest_dirty_epoch() }
    #[inline]
    pub fn dirty_epochs(&self) -> usize { self.get().dirty_epochs() }
    #[inline]
    pub fn lba_of(&self, block: u64) -> Option<u64> { self.get().lba_of(block) }
    #[inline]
    pub fn peek(&self, block: u64, dst: &mut [u8]) -> bool { self.get().peek(block, dst) }
    #[inline]
    pub fn any_dirty_in(&self, first: u64, count: u64) -> bool { self.get().any_dirty_in(first, count) }
    #[inline]
    pub fn lookup_miss_token(&self) -> u64 { self.get().lookup_miss_token() }
    #[inline]
    pub fn configure(&mut self, block: usize, mode: Mode, base_lba: u64) -> Result<(), ConfigError> { self.view().configure(block, mode, base_lba) }
    #[inline]
    pub fn reset_stats(&mut self) { self.view().reset_stats() }
    #[inline]
    pub fn lookup(&mut self, block: u64, dst: &mut [u8]) -> bool { self.view().lookup(block, dst) }
    #[inline]
    pub fn lookup_bytes(&mut self, block: u64, offset: usize, dst: &mut [u8]) -> bool { self.view().lookup_bytes(block, offset, dst) }
    #[inline]
    pub fn install(&mut self, block: u64, src: &[u8], token: u64) -> bool { self.view().install(block, src, token) }
    #[inline]
    pub fn update_if_present(&mut self, block: u64, src: &[u8]) { self.view().update_if_present(block, src) }
    #[inline]
    pub fn invalidate(&mut self, block: u64) -> bool { self.view().invalidate(block) }
    #[inline]
    pub fn invalidate_range(&mut self, first: u64, count: u64) -> usize { self.view().invalidate_range(first, count) }
    #[inline]
    pub fn invalidate_all(&mut self) -> usize { self.view().invalidate_all() }
    #[cfg(test)]
    #[inline]
    pub fn force_generation(&mut self, g: u32) { self.view().force_generation(g) }
    #[inline]
    pub fn read<D: BlockDev>(&mut self, dev: &mut D, block: u64, dst: &mut [u8]) -> Result<(), IoError> { self.view().read(dev, block, dst) }
    #[inline]
    pub fn write<D: BlockDev>(&mut self, dev: &mut D, block: u64, src: &[u8]) -> Result<(), IoError> { self.view().write(dev, block, src) }
    #[inline]
    pub fn write_dirty(&mut self, block: u64, src: &[u8]) -> Dirty { self.view().write_dirty(block, src) }
    #[inline]
    pub fn write_dirty_ahead(&mut self, block: u64, src: &[u8]) -> Dirty { self.view().write_dirty_ahead(block, src) }
    #[inline]
    pub fn checkout_run(&mut self, upto: u64, max_blocks: usize, buf: &mut [u8]) -> Option<Run> { self.view().checkout_run(upto, max_blocks, buf) }
    #[inline]
    pub fn checkout_begin(&mut self, upto: u64, max_blocks: usize, buf_len: usize) -> Option<Run> { self.view().checkout_begin(upto, max_blocks, buf_len) }
    #[inline]
    pub fn checkout_next(&mut self, run: &mut Run, buf: &mut [u8]) -> bool { self.view().checkout_next(run, buf) }
    #[inline]
    pub fn checkin(&mut self, run: &Run, ok: bool) { self.view().checkin(run, ok) }
    #[inline]
    pub fn note_ordering_flush(&mut self) { self.view().note_ordering_flush() }
    #[inline]
    pub fn barrier(&mut self) -> u64 { self.view().barrier() }
    #[inline]
    pub fn write_back_all<D: BlockDev>(&mut self, dev: &mut D) -> Result<(), IoError> { self.view().write_back_all(dev) }
    #[inline]
    pub fn sync<D: BlockDev>(&mut self, dev: &mut D) -> Result<(), IoError> { self.view().sync(dev) }
    #[inline]
    pub fn note_flushed(&mut self) { self.view().note_flushed() }
}

/// `(lines, ways, set_mask)` for `block`-byte lines. Lines past the last whole set are unused.
const fn geometry(block: usize, mode: Mode, bytes: usize, tags: usize) -> (usize, usize, u64) {
    let n = lines_for(block, bytes, tags);
    if n == 0 {
        return (0, 0, 0);
    }
    let _ = mode;
    if n <= MAX_WAYS {
        return (n, n, 0);
    }
    let sets_max = n / MAX_WAYS;
    let sets = 1usize << (usize::BITS - 1 - sets_max.leading_zeros());
    (sets * MAX_WAYS, MAX_WAYS, (sets - 1) as u64)
}

const fn lines_for(block: usize, bytes: usize, tags: usize) -> usize {
    if block < MIN_BLOCK || block > MAX_BLOCK || !block.is_power_of_two() {
        return 0;
    }
    if bytes % block != 0 {
        return 0;
    }
    let n = bytes / block;
    if n == 0 || n > tags { 0 } else { n }
}

/// Lines and bookkeeping, borrowed for a change ([`BlockCache::view`]).
pub struct CacheMut<'a> {
    c: &'a mut Core,
    tags: &'a mut [Tag],
    data: &'a mut [u8],
}

/// A cache borrowed for a look ([`BlockCache::get`]).
pub struct CacheRef<'a> {
    c: &'a Core,
    tags: &'a [Tag],
    data: &'a [u8],
}

impl<'a> CacheRef<'a> {
    pub fn block_size(&self) -> usize { self.c.block }
    pub fn line_count(&self) -> usize { self.c.lines }
    pub fn ways(&self) -> usize { self.c.ways }
    pub fn mode(&self) -> Mode { self.c.mode }
    pub fn stats(&self) -> CacheStats { self.c.stats }
    pub fn epoch(&self) -> u64 { self.c.epoch }
    /// Highest epoch a dirty line may be in: the current one, or the next when a line was written ahead.
    pub fn top_epoch(&self) -> u64 { self.c.epoch.max(self.c.ahead) }

    /// Dirty lines. A counter every transition keeps exact.
    pub fn dirty_count(&self) -> usize {
        self.c.ndirty
    }

    /// Dirty count by a scan, to check the counter.
    #[cfg(test)]
    pub fn dirty_scan(&self) -> usize {
        let g = self.c.gen;
        self.tags[..self.c.lines].iter().filter(|t| t.gen == g && t.dirty).count()
    }

    /// Oldest dirty epoch, or `None`. O(lines).
    pub fn oldest_dirty_epoch(&self) -> Option<u64> {
        if self.c.ndirty == 0 {
            return None;
        }
        let g = self.c.gen;
        self.tags[..self.c.lines].iter().filter(|t| t.gen == g && t.dirty).map(|t| t.epoch).min()
    }

    /// Distinct dirty epochs. O(lines²) at worst. Not a hot path.
    pub fn dirty_epochs(&self) -> usize {
        let g = self.c.gen;
        let live = || self.tags[..self.c.lines].iter().filter(move |t| t.gen == g && t.dirty);
        live().enumerate()
            .filter(|&(i, t)| !live().take(i).any(|u| u.epoch == t.epoch))
            .count()
    }

    fn sectors(&self) -> u32 { (self.c.block / SECTOR_BYTES) as u32 }

    /// First LBA of `block`, or `None` on overflow.
    pub fn lba_of(&self, block: u64) -> Option<u64> {
        block.checked_mul(self.sectors() as u64)?.checked_add(self.c.base_lba)
    }

    fn line(&self, i: usize) -> &'a [u8] {
        let d: &'a [u8] = self.data;
        &d[i * self.c.block..(i + 1) * self.c.block]
    }

    /// First tag of the set `block` lives in.
    #[inline]
    fn set_of(&self, block: u64) -> usize {
        (block & self.c.set_mask) as usize * self.c.ways
    }

    #[inline]
    fn find(&self, block: u64) -> Option<usize> {
        let s = self.set_of(block);
        let g = self.c.gen;
        self.tags[s..s + self.c.ways].iter().position(|t| t.gen == g && t.block == block && !t.shadow).map(|i| s + i)
    }

    /// Live line or shadow holding `block`'s dirty contents of `epoch`.
    #[inline]
    fn find_dirty_epoch(&self, block: u64, epoch: u64) -> Option<usize> {
        let s = self.set_of(block);
        let g = self.c.gen;
        self.tags[s..s + self.c.ways].iter()
            .position(|t| t.gen == g && t.block == block && t.dirty && t.epoch == epoch)
            .map(|i| s + i)
    }

    /// Copy `block` into `dst` if cached, without counting or moving it in the LRU.
    pub fn peek(&self, block: u64, dst: &mut [u8]) -> bool {
        if dst.len() != self.c.block {
            return false;
        }
        match self.find(block) {
            Some(i) => {
                dst.copy_from_slice(self.line(i));
                true
            }
            None => false,
        }
    }

    /// Whether any of `count` blocks from `first` is dirty. Past one set, one scan.
    pub fn any_dirty_in(&self, first: u64, count: u64) -> bool {
        if self.c.ndirty == 0 {
            return false;
        }
        if count <= MAX_WAYS as u64 && self.c.naway == 0 {
            let g = self.c.gen;
            return (0..count).any(|k| {
                let b = first.wrapping_add(k);
                let s = self.set_of(b);
                self.tags[s..s + self.c.ways].iter().any(|t| t.gen == g && t.block == b && t.dirty)
            });
        }
        let end = first.saturating_add(count);
        let g = self.c.gen;
        self.tags[..self.c.lines].iter().any(|t| t.gen == g && t.dirty && t.block >= first && t.block < end)
    }

    /// Token for [`install`](Self::install) after a miss.
    pub fn lookup_miss_token(&self) -> u64 { self.c.wseq }

    #[inline]
    fn live(&self, i: usize) -> bool {
        self.tags[i].gen == self.c.gen
    }

    /// An empty or clean line outside `block`'s set. `None` when every other line is dirty.
    fn free_line_elsewhere(&self, block: u64) -> Option<usize> {
        let sets = self.c.lines / self.c.ways.max(1);
        if sets <= 1 {
            return None;
        }
        let own = (block & self.c.set_mask) as usize;
        let g = self.c.gen;
        for k in 1..sets {
            let s = ((own + k) % sets) * self.c.ways;
            if let Some(j) = self.tags[s..s + self.c.ways].iter().position(|t| t.gen != g || !t.dirty) {
                return Some(s + j);
            }
        }
        None
    }

    /// Empty line, else least-recently-used clean, else oldest-epoch dirty.
    fn pick_victim(&self, block: u64) -> usize {
        let mut best_clean: Option<(u64, usize)> = None;
        let mut best_dirty: Option<((u64, u64), usize)> = None;
        let s = self.set_of(block);
        let g = self.c.gen;
        for (k, t) in self.tags[s..s + self.c.ways].iter().enumerate() {
            let i = s + k;
            if t.gen != g {
                return i;
            }
            if t.dirty {
                let k = (t.epoch, t.last_use);
                if best_dirty.map_or(true, |(b, _)| k < b) { best_dirty = Some((k, i)); }
            } else if best_clean.map_or(true, |(b, _)| t.last_use < b) {
                best_clean = Some((t.last_use, i));
            }
        }
        match (best_clean, best_dirty) {
            (Some((_, i)), _) => i,
            (None, Some((_, i))) => i,
            (None, None) => s,
        }
    }

}

impl CacheMut<'_> {
    #[inline]
    fn r(&self) -> CacheRef<'_> {
        CacheRef { c: self.c, tags: self.tags, data: self.data }
    }

    #[inline]
    pub fn block_size(&self) -> usize { self.r().block_size() }
    #[inline]
    pub fn line_count(&self) -> usize { self.r().line_count() }
    #[inline]
    pub fn ways(&self) -> usize { self.r().ways() }
    #[inline]
    pub fn mode(&self) -> Mode { self.r().mode() }
    #[inline]
    pub fn stats(&self) -> CacheStats { self.r().stats() }
    #[inline]
    pub fn epoch(&self) -> u64 { self.r().epoch() }
    #[inline]
    pub fn top_epoch(&self) -> u64 { self.r().top_epoch() }
    #[inline]
    pub fn dirty_count(&self) -> usize { self.r().dirty_count() }
    #[cfg(test)]
    #[inline]
    pub fn dirty_scan(&self) -> usize { self.r().dirty_scan() }
    #[inline]
    pub fn oldest_dirty_epoch(&self) -> Option<u64> { self.r().oldest_dirty_epoch() }
    #[inline]
    pub fn dirty_epochs(&self) -> usize { self.r().dirty_epochs() }
    #[inline]
    fn sectors(&self) -> u32 { self.r().sectors() }
    #[inline]
    pub fn lba_of(&self, block: u64) -> Option<u64> { self.r().lba_of(block) }
    #[inline]
    fn line(&self, i: usize) -> &[u8] { self.r().line(i) }
    #[inline]
    fn set_of(&self, block: u64) -> usize { self.r().set_of(block) }
    #[inline]
    fn find(&self, block: u64) -> Option<usize> { self.r().find(block) }
    #[inline]
    fn find_dirty_epoch(&self, block: u64, epoch: u64) -> Option<usize> { self.r().find_dirty_epoch(block, epoch) }
    #[inline]
    pub fn peek(&self, block: u64, dst: &mut [u8]) -> bool { self.r().peek(block, dst) }
    #[inline]
    pub fn any_dirty_in(&self, first: u64, count: u64) -> bool { self.r().any_dirty_in(first, count) }
    #[inline]
    pub fn lookup_miss_token(&self) -> u64 { self.r().lookup_miss_token() }
    #[inline]
    fn live(&self, i: usize) -> bool { self.r().live(i) }
    #[inline]
    fn free_line_elsewhere(&self, block: u64) -> Option<usize> { self.r().free_line_elsewhere(block) }
    #[inline]
    fn pick_victim(&self, block: u64) -> usize { self.r().pick_victim(block) }

    /// Change block size, mode and base. Drops every line. Refuses while any line is dirty.
    pub fn configure(&mut self, block: usize, mode: Mode, base_lba: u64) -> Result<(), ConfigError> {
        if self.dirty_count() != 0 {
            return Err(ConfigError::Dirty);
        }
        let (lines, ways, set_mask) = geometry(block, mode, self.data.len(), self.tags.len());
        if lines == 0 {
            return Err(ConfigError::BadBlockSize);
        }
        // Tags are dropped below, so an old stamp cannot alias a block under the new geometry.
        self.c.block = block;
        self.c.lines = lines;
        self.c.ways = ways;
        self.c.set_mask = set_mask;
        self.c.mode = mode;
        self.c.base_lba = base_lba;
        self.clear_tags();
        self.c.wseq = self.c.wseq.wrapping_add(1);
        Ok(())
    }

    pub fn reset_stats(&mut self) { self.c.stats = CacheStats::default(); }
    fn line_mut(&mut self, i: usize) -> &mut [u8] {
        let b = self.c.block;
        &mut self.data[i * b..(i + 1) * b]
    }

    fn touch(&mut self, i: usize) {
        self.c.clock = self.c.clock.saturating_add(1);
        self.tags[i].last_use = self.c.clock;
    }

    /// Copy `block` into `dst` if cached. A hit is counted here. [`install`](Self::install) counts the miss.
    pub fn lookup(&mut self, block: u64, dst: &mut [u8]) -> bool {
        if dst.len() != self.c.block {
            return false;
        }
        match self.find(block) {
            Some(i) => {
                dst.copy_from_slice(self.line(i));
                self.touch(i);
                self.c.stats.hits = self.c.stats.hits.saturating_add(1);
                true
            }
            None => false,
        }
    }

    /// Copy `dst.len()` bytes at `offset` of a cached line. `false` on a miss or a range past the line.
    pub fn lookup_bytes(&mut self, block: u64, offset: usize, dst: &mut [u8]) -> bool {
        let end = match offset.checked_add(dst.len()) {
            Some(e) if e <= self.c.block => e,
            _ => return false,
        };
        match self.find(block) {
            Some(i) => {
                dst.copy_from_slice(&self.line(i)[offset..end]);
                self.touch(i);
                self.c.stats.hits = self.c.stats.hits.saturating_add(1);
                true
            }
            None => false,
        }
    }

    /// Install `src` as `block`. `false` when `token` is stale, or the only victim is dirty.
    /// A stale token means a write or invalidation landed while the read was in flight. The split path never evicts a dirty line.
    pub fn install(&mut self, block: u64, src: &[u8], token: u64) -> bool {
        self.c.stats.misses = self.c.stats.misses.saturating_add(1);
        if src.len() != self.c.block || token != self.c.wseq || self.c.lines == 0 {
            return false;
        }
        if let Some(i) = self.find(block) {
            // Already cached. A dirty line is newer than the device, so keep it.
            if !self.tags[i].dirty {
                self.line_mut(i).copy_from_slice(src);
            }
            self.touch(i);
            return true;
        }
        let v = self.pick_victim(block);
        if self.live(v) && self.tags[v].dirty {
            return false;
        }
        self.fill(v, block, src, false);
        true
    }

    /// Update `block` if present, after the caller wrote the device. Never installs. The write sequence bumps either way.
    pub fn update_if_present(&mut self, block: u64, src: &[u8]) {
        self.c.wseq = self.c.wseq.wrapping_add(1);
        if src.len() != self.c.block {
            return;
        }
        if let Some(i) = self.find(block) {
            self.line_mut(i).copy_from_slice(src);
            if self.tags[i].dirty {
                self.tags[i].dirty = false;
                self.c.ndirty -= 1;
            }
        }
    }

    /// Forget `block`, dirty line included. Returns whether one was dirty.
    pub fn invalidate(&mut self, block: u64) -> bool {
        self.c.wseq = self.c.wseq.wrapping_add(1);
        let s = self.set_of(block);
        let g = self.c.gen;
        let mut was_dirty = false;
        let (lo, hi) = if self.c.naway != 0 { (0, self.c.lines) } else { (s, s + self.c.ways) };
        for i in lo..hi {
            let t = self.tags[i];
            if t.gen == g && t.block == block {
                if t.dirty { self.c.ndirty -= 1; was_dirty = true; }
                if t.away { self.c.naway -= 1; }
                self.tags[i] = EMPTY_TAG;
            }
        }
        was_dirty
    }

    /// Forget `count` blocks from `first`. Past one set, write-through drops the cache in one bump.
    /// Write-back scans and drops only lines inside the range, so other dirty lines stay.
    pub fn invalidate_range(&mut self, first: u64, count: u64) -> usize {
        if count > MAX_WAYS as u64 && self.c.ndirty != 0 && !cfg!(feature = "wb-observer-drop-canary") {
            self.c.wseq = self.c.wseq.wrapping_add(1);
            let end = first.saturating_add(count);
            let g = self.c.gen;
            let mut dropped = 0;
            let mut away = 0;
            for t in self.tags[..self.c.lines].iter_mut() {
                if t.gen == g && t.block >= first && t.block < end {
                    if t.dirty { dropped += 1; }
                    if t.away { away += 1; }
                    *t = EMPTY_TAG;
                }
            }
            self.c.ndirty -= dropped;
            self.c.naway -= away;
            return dropped;
        }
        if count > MAX_WAYS as u64 {
            return self.invalidate_all();
        }
        let mut dropped = 0;
        for k in 0..count {
            if self.invalidate(first.wrapping_add(k)) { dropped += 1; }
        }
        self.c.wseq = self.c.wseq.wrapping_add(1);
        dropped
    }

    /// Forget every line. Returns how many dirty lines were dropped.
    /// Write-through bumps the generation. Write-back counts the dirty lines first.
    pub fn invalidate_all(&mut self) -> usize {
        self.c.wseq = self.c.wseq.wrapping_add(1);
        let dropped = self.c.ndirty;
        self.c.ndirty = 0;
        self.c.naway = 0;
        self.c.gen = self.c.gen.wrapping_add(1);
        if self.c.gen == 0 {
            // After 2^32 drops, wipe the stamps so an old tag cannot alias the new generation.
            self.clear_tags();
        }
        dropped
    }

    /// Every tag empty, generation 1.
    fn clear_tags(&mut self) {
        for t in self.tags.iter_mut() {
            *t = EMPTY_TAG;
        }
        self.c.ndirty = 0;
        self.c.naway = 0;
        self.c.gen = 1;
    }

    /// Set the generation to `g` and leave the tag stamps, so the wrap is reachable.
    #[cfg(test)]
    pub fn force_generation(&mut self, g: u32) {
        self.c.gen = g;
    }

    /// A live dirty victim is written back, or refused, before this is called.
    fn fill(&mut self, i: usize, block: u64, src: &[u8], dirty: bool) {
        self.fill_at(i, block, src, dirty, self.c.epoch);
    }

    /// [`fill`](Self::fill) into `epoch`, the current one or the next for an ahead write.
    fn fill_at(&mut self, i: usize, block: u64, src: &[u8], dirty: bool, epoch: u64) {
        self.line_mut(i).copy_from_slice(src);
        let dseq = if dirty { self.next_dseq() } else { 0 };
        self.tags[i] = Tag { block, epoch, last_use: 0, gen: self.c.gen, dirty, dseq, shadow: false, away: false, data: false };
        if dirty { self.c.ndirty += 1; }
        self.touch(i);
    }

    fn next_dseq(&mut self) -> u64 {
        self.c.dseq = self.c.dseq.wrapping_add(1);
        self.c.dseq
    }

    /// Write dirty line `i`. If an older epoch was written since the last flush, flush first.
    fn write_line<D: BlockDev>(&mut self, dev: &mut D, i: usize) -> Result<(), IoError> {
        let t = self.tags[i];
        let lba = self.lba_of(t.block).ok_or(IoError::Range)?;
        let preflush = self.c.pending_lo.is_some_and(|lo| lo < t.epoch);
        let b = self.c.block;
        let flags = if preflush { FLAG_PREFLUSH } else { 0 };
        dev.write_flagged(lba, &self.data[i * b..(i + 1) * b], flags).map_err(|e| match e {
            BlockError::PreFlush => IoError::Flush(e),
            _ => IoError::Io,
        })?;
        if preflush {
            self.c.pending_lo = None;
            self.c.stats.ordering_flushes = self.c.stats.ordering_flushes.saturating_add(1);
        }
        self.tags[i].dirty = false;
        self.c.ndirty -= 1;
        if self.tags[i].shadow {
            if self.tags[i].away { self.c.naway -= 1; }
            self.tags[i] = EMPTY_TAG;
        }
        self.c.pending_lo = Some(self.c.pending_lo.map_or(t.epoch, |lo| lo.min(t.epoch)));
        self.c.stats.writebacks = self.c.stats.writebacks.saturating_add(1);
        Ok(())
    }

    /// Make room for `block`, writing a dirty victim back first.
    fn make_room<D: BlockDev>(&mut self, dev: &mut D, block: u64) -> Result<usize, IoError> {
        let v = self.pick_victim(block);
        if self.live(v) && self.tags[v].dirty {
            // Oldest dirty epoch in this set. Older epochs in other sets go out first.
            self.write_back_before(dev, self.tags[v].epoch)?;
            self.write_line(dev, v)?;
        }
        Ok(v)
    }

    /// Read one block into `dst`, from the cache or the device.
    pub fn read<D: BlockDev>(&mut self, dev: &mut D, block: u64, dst: &mut [u8]) -> Result<(), IoError> {
        if dst.len() != self.c.block {
            return Err(IoError::Range);
        }
        if self.lookup(block, dst) {
            return Ok(());
        }
        let lba = self.lba_of(block).ok_or(IoError::Range)?;
        dev.read(lba, dst).map_err(|_| IoError::Io)?;
        self.c.stats.misses = self.c.stats.misses.saturating_add(1);
        if self.c.lines == 0 {
            return Ok(());
        }
        let v = self.make_room(dev, block)?;
        self.fill(v, block, dst, false);
        Ok(())
    }

    /// Write one block as `block`, by the cache's mode.
    pub fn write<D: BlockDev>(&mut self, dev: &mut D, block: u64, src: &[u8]) -> Result<(), IoError> {
        if src.len() != self.c.block {
            return Err(IoError::Range);
        }
        let lba = self.lba_of(block).ok_or(IoError::Range)?;
        self.c.wseq = self.c.wseq.wrapping_add(1);
        if self.c.mode == Mode::WriteThrough || self.c.lines == 0 {
            dev.write(lba, src).map_err(|_| IoError::Io)?;
            if let Some(i) = self.find(block) {
                self.line_mut(i).copy_from_slice(src);
            }
            return Ok(());
        }
        if let Some(i) = self.find(block) {
            // A line written ahead. This write joins its epoch, which closes the current one first.
            if self.tags[i].dirty && self.tags[i].epoch > self.c.epoch {
                self.c.epoch = self.tags[i].epoch;
            }
            // Re-dirtying an older epoch. Write the old contents first so that epoch is complete before this block moves on.
            if self.tags[i].dirty && self.tags[i].epoch < self.c.epoch {
                self.write_back_before(dev, self.tags[i].epoch)?;
                self.write_line(dev, i)?;
            }
            self.line_mut(i).copy_from_slice(src);
            if !self.tags[i].dirty { self.c.ndirty += 1; }
            self.tags[i].dirty = true;
            self.tags[i].epoch = self.c.epoch;
            self.tags[i].dseq = self.next_dseq();
            self.touch(i);
            return Ok(());
        }
        let v = self.make_room(dev, block)?;
        self.fill(v, block, src, true);
        Ok(())
    }

    /// Dirty `block` with `src`. No device I/O.
    /// [`Dirty::NeedWriteback`] when the line holds an older epoch, or the set has no clean line. Write-through never keeps a dirty line.
    pub fn write_dirty(&mut self, block: u64, src: &[u8]) -> Dirty {
        self.write_dirty_in(block, src, false, false)
    }

    /// [`write_dirty`](Self::write_dirty) into the next epoch, without closing the current one.
    /// The block stays after every current-epoch block, including writes after this call, until the next [`barrier`](Self::barrier).
    pub fn write_dirty_ahead(&mut self, block: u64, src: &[u8]) -> Dirty {
        self.write_dirty_in(block, src, true, false)
    }

    /// [`write_dirty`](Self::write_dirty) of a file's bytes, which [`give_up`](Self::give_up) may forget.
    pub fn write_dirty_data(&mut self, block: u64, src: &[u8]) -> Dirty {
        self.write_dirty_in(block, src, false, true)
    }

    fn write_dirty_in(&mut self, block: u64, src: &[u8], ahead: bool, data: bool) -> Dirty {
        if src.len() != self.c.block || self.c.lines == 0 || self.c.mode == Mode::WriteThrough {
            return Dirty::Uncached;
        }
        let first = self.c.ndirty == 0;
        let mut te = if ahead { self.c.epoch.saturating_add(1) } else { self.c.epoch };
        if let Some(i) = self.find(block) {
            let t = self.tags[i];
            if t.dirty && t.epoch > te {
                // Held ahead. A plain write joins that epoch and closes the current one. An ahead write already targets it.
                te = t.epoch;
                if !ahead { self.c.epoch = te; }
            }
            if ahead { self.c.ahead = self.c.ahead.max(te); }
            if t.dirty && t.epoch < te && !cfg!(feature = "wb-epoch-merge-canary") {
                // Keep the older epoch as a shadow and put the new contents in another line of the set. No I/O.
                // With no clean or empty line, write back.
                if cfg!(feature = "wb-no-shadow-canary") {
                    return Dirty::NeedWriteback(t.epoch);
                }
                let v = self.pick_victim(block);
                if v != i && !(self.live(v) && self.tags[v].dirty) {
                    self.c.wseq = self.c.wseq.wrapping_add(1);
                    self.tags[i].shadow = true;
                    self.fill_at(v, block, src, true, te);
                    self.tags[v].data = data;
                    return Dirty::Done { first };
                }
                // The set is all dirty. Park the old contents in another set and update this line in place.
                let Some(w) = self.free_line_elsewhere(block) else {
                    return Dirty::NeedWriteback(t.epoch);
                };
                self.c.wseq = self.c.wseq.wrapping_add(1);
                let b = self.c.block;
                self.data.copy_within(i * b..(i + 1) * b, w * b);
                self.tags[w] = Tag { shadow: true, away: true, ..t };
                self.c.naway += 1;
                self.c.ndirty += 1;
                self.line_mut(i).copy_from_slice(src);
                self.tags[i].data = data;
                self.tags[i].epoch = te;
                self.tags[i].dseq = self.next_dseq();
                self.touch(i);
                return Dirty::Done { first };
            }
            self.c.wseq = self.c.wseq.wrapping_add(1);
            self.line_mut(i).copy_from_slice(src);
            if !t.dirty { self.c.ndirty += 1; }
            self.tags[i].dirty = true;
            self.tags[i].data = data;
            self.tags[i].epoch = te;
            self.tags[i].dseq = self.next_dseq();
            self.touch(i);
            return Dirty::Done { first };
        }
        let v = self.pick_victim(block);
        if self.live(v) && self.tags[v].dirty {
            return Dirty::NeedWriteback(self.tags[v].epoch);
        }
        if ahead { self.c.ahead = self.c.ahead.max(te); }
        self.c.wseq = self.c.wseq.wrapping_add(1);
        self.fill_at(v, block, src, true, te);
        self.tags[v].data = data;
        Dirty::Done { first }
    }

    /// Copy the next run of one epoch into `buf`. `None` when nothing dirty at epoch `<= upto` remains.
    /// Starts at the lowest block of the oldest epoch and stops before a later epoch. Lines stay dirty until [`checkin`](Self::checkin).
    pub fn checkout_run(&mut self, upto: u64, max_blocks: usize, buf: &mut [u8]) -> Option<Run> {
        let mut run = self.checkout_begin(upto, max_blocks, buf.len())?;
        while self.checkout_next(&mut run, buf) {}
        (run.blocks != 0).then_some(run)
    }

    /// Pick the next run, copying nothing. `None` when nothing dirty at epoch `<= upto` remains.
    /// The dirtying stamp is taken here, so a line dirtied before its copy stays dirty at checkin.
    /// For an owner whose lock is a spinlock: it takes the lock for each [`checkout_next`](Self::checkout_next), not across the whole copy.
    pub fn checkout_begin(&mut self, upto: u64, max_blocks: usize, buf_len: usize) -> Option<Run> {
        if self.c.ndirty == 0 || self.c.lines == 0 {
            return None;
        }
        let g = self.c.gen;
        let mut start: Option<((u64, u64), usize)> = None;
        for (i, t) in self.tags[..self.c.lines].iter().enumerate() {
            if t.gen == g && t.dirty {
                let k = (t.epoch, t.block);
                if start.map_or(true, |(b, _)| k < b) { start = Some((k, i)); }
            }
        }
        let ((epoch, block), idx0) = start?;
        if epoch > upto {
            return None;
        }
        let lba = self.lba_of(block)?;
        let b = self.c.block;
        if buf_len < b {
            return None;
        }
        let cap = max_blocks.min(buf_len / b).max(1);
        let flush_first = !cfg!(feature = "wb-no-ordering-flush-canary")
            && self.c.pending_lo.map_or(false, |lo| lo < epoch);
        Some(Run {
            block,
            lba,
            blocks: 0,
            sectors: 0,
            epoch,
            flush_first,
            seq: self.c.dseq,
            idx0,
            cap: cap as u32,
        })
    }

    /// Copy the run's next block if it is still dirty in `run.epoch`. `false` ends the run.
    /// If the first block's line is gone, the run is empty and is not checked in.
    pub fn checkout_next(&mut self, run: &mut Run, buf: &mut [u8]) -> bool {
        let n = run.blocks as usize;
        let b = self.c.block;
        if n >= run.cap as usize || buf.len() < (n + 1) * b {
            return false;
        }
        if n > 0 && cfg!(feature = "wb-no-coalesce-canary") {
            return false;
        }
        let Some(blk) = run.block.checked_add(n as u64) else { return false };
        let Some(i) = self.run_line(run, blk) else { return false };
        buf[n * b..(n + 1) * b].copy_from_slice(&self.data[i * b..(i + 1) * b]);
        run.blocks += 1;
        run.sectors += self.sectors();
        true
    }

    /// The dirty line of `blk`, a block of `run`. The first one's may be a shadow parked in another set.
    fn run_line(&self, run: &Run, blk: u64) -> Option<usize> {
        let t = self.tags[run.idx0];
        if t.gen == self.c.gen && t.block == blk && t.dirty && t.epoch == run.epoch {
            return Some(run.idx0);
        }
        self.find_dirty_epoch(blk, run.epoch)
    }

    /// The first block of `run` is a file's.
    pub fn holds_data(&self, run: &Run) -> bool {
        self.run_line(run, run.block).is_some_and(|i| self.tags[i].data)
    }

    /// The device cannot store the first block of `run`. A file's bytes are forgotten, unless they were written again since: a read then asks
    /// the device. `false`: it is not a file's, and stays.
    pub fn give_up(&mut self, run: &Run) -> bool {
        let Some(i) = self.run_line(run, run.block) else { return true };
        let t = self.tags[i];
        if t.data && t.dseq <= run.seq {
            if t.away { self.c.naway -= 1; }
            self.c.ndirty -= 1;
            self.c.wseq = self.c.wseq.wrapping_add(1);
            self.tags[i] = EMPTY_TAG;
        }
        t.data
    }

    /// The owner wrote `run` (`ok`) or failed. Success cleans lines not dirtied since checkout and marks the epoch pending a flush.
    /// Failure leaves the lines dirty.
    pub fn checkin(&mut self, run: &Run, ok: bool) {
        if !ok {
            return;
        }
        for k in 0..run.blocks as u64 {
            if let Some(i) = self.run_line(run, run.block + k) {
                let t = self.tags[i];
                if t.dseq <= run.seq {
                    self.c.ndirty -= 1;
                    self.c.stats.writebacks = self.c.stats.writebacks.saturating_add(1);
                    if t.shadow {
                        if t.away { self.c.naway -= 1; }
                        self.tags[i] = EMPTY_TAG;
                    } else {
                        self.tags[i].dirty = false;
                    }
                }
            }
        }
        self.c.pending_lo = Some(self.c.pending_lo.map_or(run.epoch, |lo| lo.min(run.epoch)));
    }

    /// The owner flushed the device for the epoch rule (`flush_first`).
    pub fn note_ordering_flush(&mut self) {
        self.c.pending_lo = None;
        self.c.stats.ordering_flushes = self.c.stats.ordering_flushes.saturating_add(1);
    }

    /// Close the current epoch, and the next one if a line was written ahead into it.
    /// Returns the highest epoch closed. A write-back must reach it to make the barrier durable.
    pub fn barrier(&mut self) -> u64 {
        let top = self.c.epoch.max(self.c.ahead);
        self.c.epoch = top.saturating_add(1);
        top
    }

    /// Write every dirty line, oldest epoch first, with no final flush. No I/O when nothing is dirty.
    pub fn write_back_all<D: BlockDev>(&mut self, dev: &mut D) -> Result<(), IoError> {
        self.write_back_before(dev, u64::MAX)
    }

    /// Write dirty lines older than `epoch`, oldest first. `u64::MAX` writes every dirty line.
    fn write_back_before<D: BlockDev>(&mut self, dev: &mut D, epoch: u64) -> Result<(), IoError> {
        if self.c.ndirty == 0 {
            return Ok(());
        }
        loop {
            // Oldest epoch, then lowest block.
            let mut next: Option<((u64, u64), usize)> = None;
            let g = self.c.gen;
            for (i, t) in self.tags[..self.c.lines].iter().enumerate() {
                if t.gen == g && t.dirty && (epoch == u64::MAX || t.epoch < epoch) {
                    let k = (t.epoch, t.block);
                    if next.map_or(true, |(b, _)| k < b) { next = Some((k, i)); }
                }
            }
            match next {
                Some((_, i)) => self.write_line(dev, i)?,
                None => return Ok(()),
            }
        }
    }

    /// Write every dirty line, then flush.
    pub fn sync<D: BlockDev>(&mut self, dev: &mut D) -> Result<(), IoError> {
        self.write_back_all(dev)?;
        dev.flush().map_err(IoError::Flush)?;
        self.c.pending_lo = None;
        Ok(())
    }

    /// The owner flushed the device. Nothing written before this is pending.
    pub fn note_flushed(&mut self) {
        self.c.pending_lo = None;
    }

}
