// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Makes an aligned block of frames whole again by moving the pages in it somewhere else. Only the reclaim task runs it.
//! The choice of block and the order of a move live here; what a holder is (a slot and a leaf) is the [`Pages`] a pager gives.

use core::sync::atomic::{AtomicU64, Ordering};

use azos_arch::PAGE_SIZE;

use crate::addr::PhysAddr;
use crate::frame::{Pfn, F_ALLOCATED, F_FREE, F_RESERVED};
use crate::pmm;

/// Does this build compact at all?
pub const ENABLED: bool = crate::resv::ENABLED && azos_limits::MM_RECLAIM_COMPRESS && azos_limits::MM_COMPACT_BUDGET_PAGES != 0;

/// Blocks one scan keeps for the holders to look at.
pub const CANDIDATES: usize = 8;
/// Frames in the largest block this moves (`resv::MAX_BLOCK_PAGES`).
pub const MAX_PAGES: usize = pmm::MASK_FRAMES;
/// Free blocks the allocator should have in hand before compaction stops being wanted.
pub const SPARE_BLOCKS: usize = 2;

/// An allocated frame no holder is named for is not a frame to move: only a bare `F_ALLOCATED` is.
#[inline]
fn movable(state: u32) -> bool {
    if cfg!(feature = "compact-moves-pinned-canary") { state & F_ALLOCATED != 0 } else { state == F_ALLOCATED }
}

/// Enough free frames for blocks, too scattered to give one.
pub fn wanted(free_pages: usize, whole_blocks: usize, pages: usize) -> bool {
    whole_blocks < SPARE_BLOCKS && free_pages >= (SPARE_BLOCKS + 1) * pages
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub base: Pfn,
    pub used: usize,
}

const NONE: Candidate = Candidate { base: Pfn(0), used: 0 };

/// The blocks of one scan, fewest used frames first.
#[derive(Clone, Copy, Debug)]
pub struct Scan {
    list: [Candidate; CANDIDATES],
    n: usize,
    /// Where the next scan starts.
    pub next: Pfn,
}

impl Scan {
    fn new(next: Pfn) -> Scan {
        Scan { list: [NONE; CANDIDATES], n: 0, next }
    }

    fn keep(&mut self, c: Candidate) {
        let mut at = self.n.min(CANDIDATES - 1);
        if self.n == CANDIDATES && self.list[at].used <= c.used {
            return;
        }
        if self.n < CANDIDATES {
            self.n += 1;
        }
        while at > 0 && self.list[at - 1].used > c.used {
            self.list[at] = self.list[at - 1];
            at -= 1;
        }
        self.list[at] = c;
    }

    pub fn list(&self) -> &[Candidate] {
        &self.list[..self.n]
    }

    pub fn is_empty(&self) -> bool {
        self.n == 0
    }
}

/// Used frames of the block at `base`, or `None` when one of its frames is not free and not a bare allocation.
fn used_in(base: usize, pages: usize) -> Option<usize> {
    let mut used = 0;
    for pfn in base..base + pages {
        let state = pmm::frame_state(pfn * PAGE_SIZE)?;
        if state == F_FREE {
            continue;
        }
        if !movable(state) {
            return None;
        }
        used += 1;
    }
    Some(used)
}

/// `blocks` aligned blocks of `pages` frames from `from`, wrapping at the end of RAM; keeps the ones with `1..=max_used` used frames and nothing a holder cannot move.
pub fn scan(from: Pfn, blocks: usize, pages: usize, max_used: usize) -> Scan {
    let (start, bytes) = pmm::managed_range();
    let (first, end) = (start / PAGE_SIZE, start / PAGE_SIZE + bytes / PAGE_SIZE);
    let lo = first.div_ceil(pages) * pages;
    let mut at = from.0.div_ceil(pages) * pages;
    let mut out = Scan::new(Pfn(lo));
    if lo + pages > end {
        return out;
    }
    for _ in 0..blocks {
        if at < lo || at + pages > end {
            at = lo;
        }
        if let Some(used) = used_in(at, pages) {
            if used != 0 && used <= max_used {
                out.keep(Candidate { base: Pfn(at), used });
            }
        }
        at += pages;
    }
    out.next = Pfn(at);
    out
}

/// What became of a page the holder was asked to put in its new frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Landed {
    /// The page lives in the new frame; the old one is the caller's.
    Moved,
    /// The page was unmapped meanwhile: the new frame is freed, the old one is the caller's.
    Gone,
    /// The page is where it was, in the old frame; the new frame is freed.
    Kept,
}

/// A holder of movable pages: the pager's slots and leaves, or a model of them.
pub trait Pages {
    /// Looks for the holders of the used frames of these blocks.
    fn census(&mut self, blocks: &[Candidate], pages: usize);
    /// Used frames of the block at `base` whose holder was found.
    fn holders(&self, base: Pfn, pages: usize) -> usize;
    /// Takes the page in `frame` out of every page table and marks it in transit. False: not movable now.
    fn lift(&mut self, frame: PhysAddr) -> bool;
    /// Every CPU has dropped what it cached of the lifted page, and no kernel copy still reads it.
    fn shoot(&mut self, frame: PhysAddr);
    fn copy(&mut self, from: PhysAddr, to: PhysAddr) {
        pmm::copy_frame(from, to);
    }
    /// Puts the lifted page in `to`, taking `to` over on every answer.
    fn land(&mut self, frame: PhysAddr, to: PhysAddr) -> Landed;
    /// Puts the lifted page back in `frame`.
    fn undo(&mut self, frame: PhysAddr);
}

/// The owner words follow the page to its new frame.
pub(crate) fn inherit(from: PhysAddr, to: PhysAddr) {
    if let (Some(a), Some(b)) = (pmm::desc_of(from.as_usize()), pmm::desc_of(to.as_usize())) {
        b.owner.store(a.owner.load(Ordering::Relaxed), Ordering::Relaxed);
        b.rmap.store(a.rmap.swap(0, Ordering::Relaxed), Ordering::Relaxed);
    }
}

/// A frame outside the block, or none. The block's free frames are off the lists, so only a frame freed meanwhile can be inside.
fn frame_outside(base: Pfn, pages: usize) -> Option<PhysAddr> {
    // The copy that follows overwrites every byte before the holder can reach the frame.
    let to = pmm::NewFrames::one().ok()?;
    let pfn = Pfn::from_phys(to.phys()).0;
    (pfn < base.0 || pfn >= base.0 + pages).then(|| to.hand_over())
}

#[derive(PartialEq, Eq)]
enum Moved {
    Done,
    Vacated,
    Failed,
}

/// Lift, shoot down, copy, land: the old frame is read only after no CPU can write it through a cached translation.
fn move_one<P: Pages>(p: &mut P, base: Pfn, pages: usize, from: PhysAddr) -> Moved {
    if !p.lift(from) {
        return Moved::Failed;
    }
    let Some(to) = frame_outside(base, pages) else {
        p.undo(from);
        return Moved::Failed;
    };
    let early = cfg!(feature = "compact-copy-first-canary");
    if early {
        p.copy(from, to);
    }
    p.shoot(from);
    if !early {
        p.copy(from, to);
    }
    inherit(from, to);
    match p.land(from, to) {
        Landed::Moved => Moved::Done,
        Landed::Gone => Moved::Vacated,
        Landed::Kept => Moved::Failed,
    }
}

/// Clears one block. True: it is a free block of the allocator again.
/// Whether the block went back whole, and how many pages were copied out of it on the way: a block given up has cost its copies all the same.
fn clear_block<P: Pages>(p: &mut P, c: Candidate, pages: usize) -> (bool, usize) {
    let order = pages.trailing_zeros() as usize;
    let took = pmm::isolate(c.base, pages);
    let mut vacated = [0u64; MAX_PAGES / 64];
    let mut whole = true;
    for i in 0..pages {
        let from = PhysAddr::new((c.base.0 + i) * PAGE_SIZE);
        let state = pmm::frame_state(from.as_usize());
        if pmm::mask_has(&took, i) && state == Some(F_RESERVED) {
            continue;
        }
        if !state.is_some_and(movable) {
            if cfg!(feature = "compact-merge-any-canary") {
                continue;
            }
            whole = false;
            break;
        }
        match move_one(p, c.base, pages, from) {
            Moved::Done | Moved::Vacated => vacated[i / 64] |= 1 << (i % 64),
            Moved::Failed => {
                whole = false;
                break;
            }
        }
    }
    let copied = vacated.iter().map(|w| w.count_ones() as usize).sum();
    if whole && pmm::merge_held(c.base, order, &took, &vacated).is_ok() {
        return (true, copied);
    }
    pmm::unisolate(c.base, pages, &took);
    for i in 0..pages {
        if pmm::mask_has(&vacated, i) {
            pmm::free_page(PhysAddr::new((c.base.0 + i) * PAGE_SIZE));
        }
    }
    (false, copied)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub blocks: usize,
    pub moved: usize,
}

static TRIED: AtomicU64 = AtomicU64::new(0);
static CLEARED: AtomicU64 = AtomicU64::new(0);

/// Blocks compaction has looked at since boot.
pub fn blocks_tried() -> u64 {
    TRIED.load(Ordering::Relaxed)
}

/// Blocks compaction made whole since boot. Far below [`blocks_tried`]: the blocks hold frames it does not move (page tables, kernel data).
pub fn blocks_cleared() -> u64 {
    CLEARED.load(Ordering::Relaxed)
}

/// Clears the blocks of `scan` whose every used frame has a holder, until `budget` pages are moved.
pub fn run<P: Pages>(p: &mut P, scan: &Scan, pages: usize, budget: usize) -> Report {
    let mut r = Report::default();
    if pages == 0 || !pages.is_power_of_two() || pages > MAX_PAGES {
        return r;
    }
    p.census(scan.list(), pages);
    for c in scan.list() {
        TRIED.fetch_add(1, Ordering::Relaxed);
        if r.moved + c.used > budget || p.holders(c.base, pages) != c.used {
            continue;
        }
        let (whole, copied) = clear_block(p, *c, pages);
        if whole {
            CLEARED.fetch_add(1, Ordering::Relaxed);
            r.blocks += 1;
        }
        r.moved += if cfg!(feature = "compact-free-giveup-canary") && !whole { 0 } else { copied };
    }
    r
}
