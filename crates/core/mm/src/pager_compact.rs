// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Anonymous pages moved for compaction, and a full 2 MiB block gathered into one leaf. The reclaim task is the only caller.
use super::*;
use crate::compact::{self, Candidate, Landed, Pages, Report};
use crate::frame::{Pfn, F_ALLOCATED};
use alloc::vec::Vec;

/// Blocks one compaction scan looks at.
const SCAN_BLOCKS: usize = 64;
/// Pages the holder walk reads per page it may move.
const CENSUS_FACTOR: usize = 256;
/// Pages read under one hold of a space.
const LOOK_PAGES: usize = 64;
/// Blocks one gathering pass examines.
const GATHER_LOOKS: usize = 64;

static NEXT_BLOCK: AtomicUsize = AtomicUsize::new(0);
static CENSUS_PASSED: AtomicUsize = AtomicUsize::new(0);
static GATHER_PASSED: AtomicUsize = AtomicUsize::new(0);

/// Takes the page at `va` out of the table and marks its slot in transit, if the slot still names `frame` and nothing holds it still.
fn lift_page(space: SpaceRef, va: usize, frame: PhysAddr) -> Option<Flight> {
    let root = space.root();
    if block_reserved(root, resv::block_of(va)) {
        return None;
    }
    let ticket = TICKET.fetch_add(1, Ordering::Relaxed);
    RECLAIMING.fetch_add(1, Ordering::AcqRel);
    let mut split = None;
    let taken = space.lock().and_then(|mut sp| {
        let named = anon_slot(&sp, va).is_some_and(|s| slot::frame_of(s.load(Ordering::Acquire)) == Some(frame.as_usize()));
        if named { DomainReclaim::take_out_locked(&mut sp, root, va, ticket, &mut split) } else { None }
    });
    if let Some((first, pages)) = split {
        crate::vmm::user_shootdown(root, first, pages * PAGE_SIZE);
    }
    let Some((got, original)) = taken else {
        RECLAIMING.fetch_sub(1, Ordering::AcqRel);
        return None;
    };
    Some(Flight { space, va, frame: got, original, ticket, state: FlightState::Out })
}

/// The lifted page goes back in the frame `to` (or, with none, where it was). `to` is the callee's on every answer.
fn settle(f: Flight, to: Option<PhysAddr>) -> Landed {
    let target = to.and_then(|t| ARCH.pte_make_leaf(t.as_usize(), ARCH.pte_perms(f.original), 0).ok().map(|w| (t, w)));
    let (frame, word) = target.unwrap_or((f.frame, f.original));
    let back = f.state == FlightState::Out
        && f.space.lock().is_some_and(|mut sp| {
            let Some(slot) = DomainReclaim::slot_of(&sp, &f) else { return false };
            let leaf = DomainReclaim::leaf_of(&sp, &f);
            let put = slot::put_back_page(slot, f.ticket, frame.as_usize(), || {
                leaf.is_some_and(|l| crate::pt::pt_cas(l, ARCH.pte_empty(), word).is_ok())
            });
            if put == slot::PutBack::Emptied {
                sp.committed = sp.committed.saturating_sub(1);
            }
            put == slot::PutBack::Back
        });
    if back {
        ARCH.flush_tlb_page(f.va);
    }
    DomainReclaim::finish(f);
    let moved = back && target.is_some();
    if let Some(t) = to {
        if !moved {
            pmm::free_page(t);
        }
    }
    match (back, moved) {
        (true, true) => Landed::Moved,
        (true, false) => Landed::Kept,
        (false, _) => Landed::Gone,
    }
}

/// A lifted page goes back where it was. If it was unmapped meanwhile its frame is ours to free, and a CPU of a sibling thread may still hold a translation from before the lift: every CPU drops it before the frame can have another owner.
fn give_up(f: Flight) {
    if settle(f, None) == Landed::Gone {
        if !cfg!(feature = "compact-undo-no-shoot-canary") {
            vmm::user_shootdown(f.space.root(), f.va, PAGE_SIZE);
        }
        pmm::free_page(f.frame);
    }
}

/// Is a Domain's memory pinned right now? Asked before every lift: a lock taken during the pass stops it at the next page.
pub type Pinned<'a> = &'a dyn Fn(SpaceRef) -> bool;

#[derive(Clone, Copy)]
struct Hit {
    frame: usize,
    space: SpaceRef,
    va: usize,
}

/// The pages of some spaces, as [`compact::run`] sees them.
struct Mover<'a> {
    spaces: &'a [SpaceRef],
    hits: Vec<Hit>,
    cap: usize,
    held: Option<Flight>,
    pinned: Pinned<'a>,
}

impl Mover<'_> {
    fn look(&mut self, r: SpaceRef, m: &Mapping, va: usize, end: usize, near: &impl Fn(usize) -> bool) {
        let Some(sp) = r.lock().filter(|sp| sp.recorded) else { return };
        let Some((mm, o)) = sp.anon_at(va).filter(|(mm, _)| mm.anon_obj() == m.anon_obj()) else { return };
        let mut v = va;
        while v < end && self.hits.len() < self.cap {
            if let Some(f) = slot::frame_of(o.look(mm.page_index(v)).0) {
                if near(f) && pmm::frame_state(f) == Some(F_ALLOCATED) && !crate::cow_table::page_is_shared(f) {
                    self.hits.push(Hit { frame: f, space: r, va: v });
                }
            }
            v += PAGE_SIZE;
        }
    }
}

impl Pages for Mover<'_> {
    fn census(&mut self, blocks: &[Candidate], pages: usize) {
        let near = |frame: usize| {
            let pfn = frame / PAGE_SIZE;
            blocks.iter().any(|c| pfn >= c.base.0 && pfn < c.base.0 + pages)
        };
        let limit = self.cap.saturating_mul(CENSUS_FACTOR);
        let mut skip = CENSUS_PASSED.load(Ordering::Relaxed);
        let (mut passed, mut seen, mut full) = (0usize, 0usize, true);
        'walk: for &r in self.spaces {
            let mut maps = [Mapping::anon(0, 0, false, 0, 0); FORK_BATCH];
            let mut at = 0;
            loop {
                let n = mappings_from(r, at, &mut maps);
                if n == 0 {
                    break;
                }
                at += n;
                for m in &maps[..n] {
                    if m.anon_obj().is_none() {
                        continue;
                    }
                    let mut va = m.start;
                    while va < m.end {
                        let end = (va + LOOK_PAGES * PAGE_SIZE).min(m.end);
                        let count = (end - va) / PAGE_SIZE;
                        if skip >= count {
                            skip -= count;
                            passed += count;
                            va = end;
                            continue;
                        }
                        skip = 0;
                        if seen >= limit || self.hits.len() >= self.cap {
                            full = false;
                            break 'walk;
                        }
                        self.look(r, m, va, end, &near);
                        seen += count;
                        passed += count;
                        va = end;
                    }
                }
            }
        }
        CENSUS_PASSED.store(if full { 0 } else { passed }, Ordering::Relaxed);
        self.hits.sort_unstable_by_key(|h| h.frame);
    }

    fn holders(&self, base: Pfn, pages: usize) -> usize {
        let (lo, hi) = (base.0 * PAGE_SIZE, (base.0 + pages) * PAGE_SIZE);
        self.hits.iter().filter(|h| h.frame >= lo && h.frame < hi).count()
    }

    fn lift(&mut self, frame: PhysAddr) -> bool {
        let Ok(i) = self.hits.binary_search_by_key(&frame.as_usize(), |h| h.frame) else { return false };
        let h = self.hits[i];
        if (self.pinned)(h.space) {
            return false;
        }
        self.held = lift_page(h.space, h.va, frame);
        self.held.is_some()
    }

    fn shoot(&mut self, _frame: PhysAddr) {
        if let Some(f) = self.held.as_ref() {
            vmm::user_shootdown(f.space.root(), f.va, PAGE_SIZE);
        }
    }

    fn land(&mut self, _frame: PhysAddr, to: PhysAddr) -> Landed {
        match self.held.take() {
            Some(f) => settle(f, Some(to)),
            None => {
                pmm::free_page(to);
                Landed::Kept
            }
        }
    }

    fn undo(&mut self, _frame: PhysAddr) {
        if let Some(f) = self.held.take() {
            give_up(f);
        }
    }
}

/// One compaction pass over the next blocks of RAM: at most `budget` pages move. The spaces are the movable ones: no locked Domain's.
pub fn compact_pass(spaces: &[SpaceRef], pinned: Pinned<'_>, budget: usize) -> Report {
    let pages = resv::BLOCK_PAGES;
    if !resv::ENABLED || budget == 0 || pages > compact::MAX_PAGES {
        return Report::default();
    }
    let scan = compact::scan(Pfn(NEXT_BLOCK.load(Ordering::Relaxed)), SCAN_BLOCKS, pages, budget);
    NEXT_BLOCK.store(scan.next.0, Ordering::Relaxed);
    if scan.is_empty() {
        return Report::default();
    }
    let cap = budget.min(compact::CANDIDATES * compact::MAX_PAGES);
    let mut hits = Vec::new();
    if hits.try_reserve_exact(cap).is_err() {
        return Report::default();
    }
    compact::run(&mut Mover { spaces, hits, cap, held: None, pinned }, &scan, pages, budget)
}

enum Gathered {
    No,
    /// The pages were copied and the block did not become a leaf: the copy is spent all the same.
    Spent,
    InPlace,
    Copied,
}

/// The frames of a block that one record covers whole and that is fully resident in unshared pages, or none.
fn resident_block(r: SpaceRef, block: usize, frames: &mut Vec<usize>) -> Option<bool> {
    frames.clear();
    r.lock().filter(|sp| sp.recorded).and_then(|sp| {
        if sp.forking != 0 || sp.reclaiming != 0 {
            return None;
        }
        let (m, o) = sp.anon_at(block)?;
        if !resv::covers(m.start, m.end, block) {
            return None;
        }
        for i in 0..resv::BLOCK_PAGES {
            let f = slot::frame_of(o.look(m.page_index(block + i * PAGE_SIZE)).0)?;
            if pmm::desc_of(f).is_none() || crate::cow_table::page_is_shared(f) {
                return None;
            }
            frames.push(f);
        }
        Some(m.write)
    })
}

/// One leaf for the block at `block` when every page is resident: in place when its frames already are one aligned run, else copied into a new one.
/// A block that becomes one leaf must hold no frame a fork shares: a later write permission on the leaf would write into the other space's pages.
fn unshared(frame: impl Fn(usize) -> usize) -> bool {
    (0..resv::BLOCK_PAGES).all(|i| !crate::cow_table::page_is_shared(frame(i)))
}

fn gather_block(r: SpaceRef, block: usize, may_copy: bool, frames: &mut Vec<usize>, pinned: Pinned<'_>) -> Gathered {
    let root = r.root();
    if pinned(r) || block_reserved(root, block) || !crate::uaccess::walking(|| vmm::look(root, block)).is_ok_and(|l| l.level == 0) {
        return Gathered::No;
    }
    let Some(write) = resident_block(r, block, frames) else { return Gathered::No };
    let run0 = frames[0];
    if run0 % resv::BLOCK_SIZE == 0 && frames.iter().enumerate().all(|(i, &f)| f == run0 + i * PAGE_SIZE) {
        let old = r
            .lock()
            .filter(|sp| sp.recorded && sp.forking == 0 && unshared(|i| frames[i]))
            .and_then(|_sp| vmm::promote_user_block(root, block, run0, write));
        return match old {
            Some((l0, flushed)) => {
                vmm::promote_finish(root, block, l0, flushed);
                Gathered::InPlace
            }
            None => Gathered::No,
        };
    }
    if !may_copy {
        return Gathered::No;
    }
    // The copy below overwrites every frame of the run before a leaf names it.
    let Ok(fresh) = NewFrames::run(resv::BLOCK_PAGES, resv::BLOCK_SIZE) else { return Gathered::No };
    let mut flights: Vec<Flight> = Vec::new();
    if flights.try_reserve_exact(resv::BLOCK_PAGES).is_err() {
        return Gathered::No;
    }
    for i in 0..resv::BLOCK_PAGES {
        let lifted = if pinned(r) { None } else { lift_page(r, block + i * PAGE_SIZE, PhysAddr::new(frames[i])) };
        match lifted {
            Some(f) => flights.push(f),
            None => {
                for f in flights.drain(..) {
                    give_up(f);
                }
                return Gathered::No;
            }
        }
    }
    let run = fresh.hand_over().as_usize();
    vmm::user_shootdown(root, block, resv::BLOCK_SIZE);
    for (i, f) in flights.iter().enumerate() {
        let to = PhysAddr::new(run + i * PAGE_SIZE);
        pmm::copy_frame(f.frame, to);
        compact::inherit(f.frame, to);
    }
    for (i, f) in flights.iter().enumerate() {
        if settle(*f, Some(PhysAddr::new(run + i * PAGE_SIZE))) != Landed::Kept {
            pmm::free_page(f.frame);
        }
    }
    let old = r
        .lock()
        .filter(|sp| sp.recorded && sp.forking == 0 && unshared(|i| run + i * PAGE_SIZE))
        .and_then(|_sp| vmm::promote_user_block(root, block, run, write));
    match old {
        Some((l0, flushed)) => {
            vmm::promote_finish(root, block, l0, flushed);
            Gathered::Copied
        }
        None => Gathered::Spent,
    }
}

/// One pass over the next 2 MiB blocks of the spaces' anonymous regions: a block whose pages are all resident, unshared and apart from a 2 MiB leaf becomes one.
/// At most `budget` pages are copied. Returns the blocks that now are one leaf.
pub fn collapse_pass(spaces: &[SpaceRef], pinned: Pinned<'_>, budget: usize) -> usize {
    if !resv::ENABLED {
        return 0;
    }
    let mut frames: Vec<usize> = Vec::new();
    if frames.try_reserve_exact(resv::BLOCK_PAGES).is_err() {
        return 0;
    }
    let (mut copies, mut done, mut looked) = (budget, 0usize, 0usize);
    let mut skip = GATHER_PASSED.load(Ordering::Relaxed);
    let mut passed = 0usize;
    for &r in spaces {
        let mut maps = [Mapping::anon(0, 0, false, 0, 0); FORK_BATCH];
        let mut at = 0;
        loop {
            let n = mappings_from(r, at, &mut maps);
            if n == 0 {
                break;
            }
            at += n;
            for m in &maps[..n] {
                if m.anon_obj().is_none() {
                    continue;
                }
                let mut block = m.start.div_ceil(resv::BLOCK_SIZE) * resv::BLOCK_SIZE;
                while block + resv::BLOCK_SIZE <= m.end {
                    if skip > 0 {
                        skip -= 1;
                    } else {
                        if looked >= GATHER_LOOKS {
                            GATHER_PASSED.store(passed, Ordering::Relaxed);
                            return done;
                        }
                        looked += 1;
                        match gather_block(r, block, copies >= resv::BLOCK_PAGES, &mut frames, pinned) {
                            Gathered::No => {}
                            Gathered::Spent => copies -= resv::BLOCK_PAGES,
                            Gathered::InPlace => done += 1,
                            Gathered::Copied => {
                                done += 1;
                                copies -= resv::BLOCK_PAGES;
                            }
                        }
                    }
                    passed += 1;
                    block += resv::BLOCK_SIZE;
                }
            }
        }
    }
    GATHER_PASSED.store(0, Ordering::Relaxed);
    done
}

/// Host suites only: one page of `r` moved to a frame of its own, as compaction does it.
#[cfg(not(target_os = "none"))]
pub fn shim_relocate(r: SpaceRef, va: usize) -> bool {
    let frame = r.lock().and_then(|sp| anon_slot(&sp, va).and_then(|s| slot::frame_of(s.load(Ordering::Acquire))));
    let Some(frame) = frame else { return false };
    let Some(f) = lift_page(r, va, PhysAddr::new(frame)) else { return false };
    let Ok(to) = pmm::alloc_page() else {
        give_up(f);
        return false;
    };
    vmm::user_shootdown(r.root(), va, PAGE_SIZE);
    pmm::copy_frame(f.frame, to);
    let moved = settle(f, Some(to)) == Landed::Moved;
    if moved {
        pmm::free_page(f.frame);
    }
    moved
}

/// Host suites only: lift the page at `va`, let `between` run (a sibling thread unmaps it), then take the way back a failed move takes.
#[cfg(not(target_os = "none"))]
pub fn shim_undo_after(r: SpaceRef, va: usize, between: &dyn Fn()) -> bool {
    let frame = r.lock().and_then(|sp| anon_slot(&sp, va).and_then(|s| slot::frame_of(s.load(Ordering::Acquire))));
    let Some(frame) = frame else { return false };
    let Some(f) = lift_page(r, va, PhysAddr::new(frame)) else { return false };
    between();
    let mut m = Mover { spaces: &[], hits: Vec::new(), cap: 0, held: Some(f), pinned: &|_| false };
    m.undo(PhysAddr::new(frame));
    true
}
