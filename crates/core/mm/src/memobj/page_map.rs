// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What an object knows of each page: its frame, its marks, the installs in flight. No other field is per page.
//! Pages come in runs of [`RUN`], one word of marks each: a test over many pages reads words, not pages.
//!
//! The first run is in the map. The others hang from a tree of [`FAN`]-way nodes on the kernel heap, made where a page
//! needs one. The memory is taken with no lock held ([`Spare`]) and linked under the table's.

extern crate alloc;

use super::*;
use alloc::boxed::Box;
use alloc::vec::Vec;

/// Pages of a run: the bits of one word.
pub(super) const RUN: usize = MEMOBJ_RUN_PAGES;

const FAN_BITS: u32 = 6;
const FAN: usize = 1 << FAN_BITS;
/// Levels of nodes the largest object needs.
const MAX_LEVELS: usize = levels_for(MAX_MEMOBJ_PAGES);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(usize)]
pub(super) enum Mark {
    /// The page has a frame.
    Resident,
    /// A clone shares the frame. Cleared by [`memobj_cow_break`]; a mapping for write breaks every one first.
    Cow,
    /// The page is in the pool or on swap, with no frame. Never without [`ATTR_SWAPPABLE`].
    Out,
    /// The reclaimer is storing the page (its frame is the reclaimer's, `Out` is clear) or a fault is restoring it
    /// (`Out` is set). One mover at a time.
    Transit,
    /// Paged: written since its last write-back.
    Dirty,
    /// Paged: being written back. Not dropped or rewritten until that ends.
    Flushing,
    /// Paged: a write-back cleared the page's dirty state in a leaf and has not yet marked it `Dirty`. Another caller
    /// that finds the leaf clean must not take the page for written to the file (`memobj_paged_in_flight_ref`).
    Scanning,
    /// Paged: read ahead of its reader and not used yet.
    Ahead,
    /// Paged: an `Ahead` page whose first use asks for the next window.
    Trigger,
}
const MARKS: usize = Mark::Trigger as usize + 1;

/// Runs whose payers change in one hold of the table lock ([`PageMap::repay`]): as many pages as an eviction looks at.
pub(super) const REPAY_RUNS: usize = 4;

struct Run {
    /// One slot word per page ([`crate::slot`]): a frame while resident, empty otherwise.
    slots: [u64; RUN],
    marks: [u64; MARKS],
    /// Fault installs in flight. A frame about to be installed is not taken, and one page's install does not hold off
    /// another. At most `MAX_TASKS` ([`InstallCount`]).
    installs: [InstallCount; RUN],
    /// Paged: whose share of the cache each frame counts in ([`cache_share`]), 0 for the kernel's.
    payer: [cache_share::Row; RUN],
}

impl Run {
    const EMPTY: Run = Run { slots: [crate::slot::EMPTY; RUN], marks: [0; MARKS], installs: [0; RUN], payer: [0; RUN] };

    fn each_frame(&self, f: &mut impl FnMut(Gone)) {
        for (b, &w) in self.slots.iter().enumerate() {
            if let Some(pa) = crate::slot::frame_of(w) {
                f(Gone { pa, shared: self.marks[Mark::Cow as usize] >> b & 1 != 0, payer: self.payer[b] });
            }
        }
    }
}

/// A frame on its way out of an object.
pub(super) struct Gone {
    pub(super) pa: usize,
    /// A clone shares it.
    pub(super) shared: bool,
    pub(super) payer: cache_share::Row,
}

/// The runs of a map from some page on, cut off it whole.
pub(super) struct Tail(Vec<Kid>);

impl Tail {
    pub(super) const EMPTY: Tail = Tail(Vec::new());

    /// Room for what a cut takes: at most a node's children a level. No lock held.
    pub(super) fn room() -> Option<Tail> {
        let mut v = Vec::new();
        v.try_reserve_exact(FAN * MAX_LEVELS).ok()?;
        Some(Tail(v))
    }

    pub(super) fn each_frame(&self, f: &mut impl FnMut(Gone)) {
        self.0.iter().for_each(|k| k.each(0, 0, &mut |_, run| run.each_frame(f)));
    }
}

/// What hangs from a node. A run is at the bottom, `levels` below the map.
enum Kid {
    Empty,
    Node(Box<[Kid; FAN]>),
    Run(Box<[Run; 1]>),
}

impl Kid {
    /// Every run below, in order, with its number. `shift`: the bits of a run number below this place.
    fn each(&self, base: usize, shift: u32, f: &mut dyn FnMut(usize, &Run)) {
        match self {
            Kid::Empty => {}
            Kid::Run(r) => f(base, &r[0]),
            Kid::Node(n) => {
                let shift = shift.saturating_sub(FAN_BITS);
                n.iter().enumerate().for_each(|(k, kid)| kid.each(base + (k << shift), shift, f));
            }
        }
    }

    /// The first run from number `k` on.
    fn seek(&self, base: usize, shift: u32, k: usize) -> Option<usize> {
        match self {
            Kid::Empty => None,
            Kid::Run(_) => (base >= k).then_some(base),
            Kid::Node(n) => {
                let shift = shift - FAN_BITS;
                let first = k.saturating_sub(base) >> shift;
                (first..FAN).find_map(|c| n[c].seek(base + (c << shift), shift, k))
            }
        }
    }

    /// Move every run from number `k` on to `out`, which has room.
    fn cut(&mut self, base: usize, shift: u32, k: usize, out: &mut Vec<Kid>) {
        if matches!(self, Kid::Empty) || base + (1 << shift) <= k {
            return;
        }
        if base >= k {
            out.push(core::mem::replace(self, Kid::Empty));
        } else if let Kid::Node(n) = self {
            let shift = shift - FAN_BITS;
            n.iter_mut().enumerate().for_each(|(c, kid)| kid.cut(base + (c << shift), shift, k, out));
        }
    }
}

/// `N` of a thing on the heap. `None`: no memory.
fn boxed<T, const N: usize>(mut make: impl FnMut() -> T) -> Option<Box<[T; N]>> {
    let mut v = Vec::new();
    v.try_reserve_exact(N).ok()?;
    v.extend((0..N).map(|_| make()));
    v.into_boxed_slice().try_into().ok()
}

/// Levels of nodes over the runs of an object of `pages`, the first run aside.
const fn levels_for(pages: usize) -> usize {
    let (mut runs, mut levels) = (pages.div_ceil(RUN), 0);
    while runs > 1 {
        runs = runs.div_ceil(FAN);
        levels += 1;
    }
    levels
}

/// The heap a map of `pages` holds when every page has its place.
pub(super) const fn heap_bytes(pages: usize) -> u64 {
    let mut n = pages.div_ceil(RUN);
    let mut bytes = n.saturating_sub(1) * core::mem::size_of::<Run>();
    while n > 1 {
        n = n.div_ceil(FAN);
        bytes += n * core::mem::size_of::<[Kid; FAN]>();
    }
    bytes as u64
}

/// Memory for the places [`PageMap::missing`] counted, taken with no lock held. What is not linked goes back when it drops:
/// keep it until the table is unlocked.
pub(super) struct Spare {
    nodes: [Option<Box<[Kid; FAN]>>; MAX_LEVELS],
    run: Option<Box<[Run; 1]>>,
}

/// How many times a test lets [`Spare::take`] find memory.
#[cfg(test)]
pub(super) static SPARES: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(usize::MAX);

impl Spare {
    pub(super) const NONE: Spare = Spare { nodes: [const { None }; MAX_LEVELS], run: None };

    /// Canary `page-map-inline-only-canary`: there is never memory for a second run.
    pub(super) fn take(missing: usize) -> Option<Spare> {
        let mut out = Self::NONE;
        if missing == 0 {
            return Some(out);
        }
        #[cfg(test)]
        if SPARES.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1)).is_err() {
            return None;
        }
        if cfg!(feature = "page-map-inline-only-canary") {
            return None;
        }
        out.run = Some(boxed(|| Run::EMPTY)?);
        for n in out.nodes.iter_mut().take(missing - 1) {
            *n = Some(boxed(|| Kid::Empty)?);
        }
        Some(out)
    }
}

pub(super) struct PageMap {
    first: Run,
    rest: Kid,
    levels: u8,
    /// Pages with each mark, and installs in flight over all pages.
    counts: [u32; MARKS],
    installs: u32,
}

/// The run of page `i` and its bit there.
#[inline]
const fn at(i: usize) -> (usize, u64) {
    (i / RUN, 1u64 << (i % RUN))
}

impl PageMap {
    /// A map of `pages` with a place for the first run only.
    pub(super) const fn new(pages: usize) -> PageMap {
        PageMap { first: Run::EMPTY, rest: Kid::Empty, levels: levels_for(pages) as u8, counts: [0; MARKS], installs: 0 }
    }

    /// This map, empty, for `pages`. What it held drops with it, frames not freed: only for a map that holds none.
    pub(super) fn clear_for(&mut self, pages: usize) {
        const NONE: PageMap = PageMap::new(0);
        *self = NONE;
        self.levels = levels_for(pages) as u8;
    }

    /// A map of `pages` with a place for each. `None`: no memory. No lock held.
    pub(super) fn full(pages: usize) -> Option<PageMap> {
        let mut map = PageMap::new(pages);
        for i in (RUN..pages).step_by(RUN) {
            let mut spare = Spare::take(map.missing(i))?;
            if !map.link(i, &mut spare) {
                return None;
            }
        }
        Some(map)
    }

    /// The bits of a run number below the top node.
    #[inline]
    fn top(&self) -> u32 {
        u32::from(self.levels) * FAN_BITS
    }

    #[inline]
    fn run(&self, k: usize) -> Option<&Run> {
        if k == 0 {
            return Some(&self.first);
        }
        let mut shift = self.top();
        if k >> shift != 0 {
            return None;
        }
        let mut kid = &self.rest;
        loop {
            match kid {
                Kid::Empty => return None,
                Kid::Run(r) => return Some(&r[0]),
                Kid::Node(n) => {
                    shift -= FAN_BITS;
                    kid = &n[(k >> shift) % FAN];
                }
            }
        }
    }

    #[inline]
    fn run_mut(&mut self, k: usize) -> Option<&mut Run> {
        if k == 0 {
            return Some(&mut self.first);
        }
        let mut shift = self.top();
        if k >> shift != 0 {
            return None;
        }
        let mut kid = &mut self.rest;
        loop {
            match kid {
                Kid::Empty => return None,
                Kid::Run(r) => return Some(&mut r[0]),
                Kid::Node(n) => {
                    shift -= FAN_BITS;
                    kid = &mut n[(k >> shift) % FAN];
                }
            }
        }
    }

    /// What page `i` needs before it can hold anything: its run and the nodes above it. 0: it has a place.
    pub(super) fn missing(&self, i: usize) -> usize {
        let k = i / RUN;
        if k == 0 {
            return 0;
        }
        let mut shift = self.top();
        let mut kid = &self.rest;
        while let Kid::Node(n) = kid {
            shift -= FAN_BITS;
            kid = &n[(k >> shift) % FAN];
        }
        if matches!(kid, Kid::Run(_)) { 0 } else { (shift / FAN_BITS) as usize + 1 }
    }

    /// Make the place of page `i` from `spare`. `false`: `spare` was short, or the page is past the map.
    pub(super) fn link(&mut self, i: usize, spare: &mut Spare) -> bool {
        let k = i / RUN;
        let mut shift = self.top();
        if k == 0 {
            return true;
        }
        if k >> shift != 0 {
            return false;
        }
        let mut kid = &mut self.rest;
        loop {
            if matches!(kid, Kid::Empty) {
                let new = if shift == 0 {
                    spare.run.take().map(Kid::Run)
                } else {
                    spare.nodes.iter_mut().find_map(Option::take).map(Kid::Node)
                };
                let Some(new) = new else { return false };
                *kid = new;
            }
            match kid {
                Kid::Empty => return false,
                Kid::Run(_) => return true,
                Kid::Node(n) => {
                    shift -= FAN_BITS;
                    kid = &mut n[(k >> shift) % FAN];
                }
            }
        }
    }

    /// Every run that has a place, in order, with its number.
    fn each(&self, f: &mut dyn FnMut(usize, &Run)) {
        f(0, &self.first);
        self.rest.each(0, self.top(), f);
    }

    fn each_mut(&mut self, f: &mut impl FnMut(&mut Run)) {
        fn walk(kid: &mut Kid, f: &mut impl FnMut(&mut Run)) {
            match kid {
                Kid::Empty => {}
                Kid::Run(r) => f(&mut r[0]),
                Kid::Node(n) => n.iter_mut().for_each(|kid| walk(kid, f)),
            }
        }
        f(&mut self.first);
        walk(&mut self.rest, f);
    }

    /// Every frame in the map.
    pub(super) fn each_frame(&self, f: &mut impl FnMut(Gone)) {
        self.each(&mut |_, run| run.each_frame(f));
    }

    /// The first run from number `k` on that has a place.
    pub(super) fn next_run(&self, k: usize) -> Option<usize> {
        if k == 0 { Some(0) } else { self.rest.seek(0, self.top(), k) }
    }

    /// The first page from `from` on with the mark.
    pub(super) fn next(&self, m: Mark, from: usize) -> Option<usize> {
        if !self.any(m) {
            return None;
        }
        let mut k = from / RUN;
        let mut bits = self.bits(m, k) & !all_pages(from % RUN);
        while bits == 0 {
            k = self.next_run(k + 1)?;
            bits = self.bits(m, k);
        }
        Some(k * RUN + bits.trailing_zeros() as usize)
    }

    /// The last page with the mark.
    pub(super) fn last(&self, m: Mark) -> Option<usize> {
        let mut last = None;
        self.each(&mut |k, run| {
            if let Some(b) = run.marks[m as usize].checked_ilog2() {
                last = Some(k * RUN + b as usize);
            }
        });
        last
    }

    /// Take the runs past the one of page `from` whole. The pages of its own run are the caller's to take.
    pub(super) fn cut(&mut self, from: usize, tail: &mut Tail) {
        self.rest.cut(0, self.top(), from / RUN + 1, &mut tail.0);
        let (counts, installs) = (&mut self.counts, &mut self.installs);
        tail.0.iter().for_each(|k| k.each(0, 0, &mut |_, run| {
            counts.iter_mut().zip(&run.marks).for_each(|(n, bits)| *n -= bits.count_ones());
            *installs -= run.installs.iter().map(|&n| u32::from(n)).sum::<u32>();
        }));
    }

    #[inline]
    pub(super) fn payer(&self, i: usize) -> cache_share::Row {
        self.run(i / RUN).map_or(0, |r| r.payer[i % RUN])
    }

    pub(super) fn set_payer(&mut self, i: usize, row: cache_share::Row) {
        if let Some(r) = self.run_mut(i / RUN) {
            r.payer[i % RUN] = row;
        }
    }

    /// The payers in up to [`REPAY_RUNS`] runs, from number `k` on, become what `to` answers for them. The run to go on from;
    /// `None`: there is no more.
    pub(super) fn repay(&mut self, mut k: usize, mut to: impl FnMut(cache_share::Row) -> cache_share::Row) -> Option<usize> {
        for _ in 0..REPAY_RUNS {
            k = self.next_run(k)?;
            self.run_mut(k)?.payer.iter_mut().for_each(|p| *p = to(*p));
            k += 1;
        }
        Some(k)
    }

    #[inline]
    pub(super) fn frame(&self, i: usize) -> Option<usize> {
        crate::slot::frame_of(self.run(i / RUN)?.slots[i % RUN])
    }

    /// `false`: the page has no place in the map.
    pub(super) fn set_frame(&mut self, i: usize, pa: usize) -> bool {
        let Some(run) = self.run_mut(i / RUN) else { return false };
        run.slots[i % RUN] = crate::slot::frame(pa);
        self.put(Mark::Resident, i, true);
        true
    }

    pub(super) fn take_frame(&mut self, i: usize) -> Option<usize> {
        let word = core::mem::replace(&mut self.run_mut(i / RUN)?.slots[i % RUN], crate::slot::EMPTY);
        [Mark::Resident, Mark::Ahead, Mark::Trigger].iter().for_each(|&m| self.put(m, i, false));
        crate::slot::frame_of(word)
    }

    #[inline]
    pub(super) fn has(&self, m: Mark, i: usize) -> bool {
        let (k, bit) = at(i);
        self.bits(m, k) & bit != 0
    }

    /// Canary `page-map-out-bit-lost-canary`: a page that leaves is not marked out.
    pub(super) fn put(&mut self, m: Mark, i: usize, on: bool) {
        if m == Mark::Out && on && cfg!(feature = "page-map-out-bit-lost-canary") {
            return;
        }
        let (k, bit) = at(i);
        if on { self.add(m, k, bit) } else { self.clear(m, k, bit) }
    }

    /// The pages of run `k` with mark `m`, one bit each.
    #[inline]
    pub(super) fn bits(&self, m: Mark, k: usize) -> u64 {
        self.run(k).map_or(0, |r| r.marks[m as usize])
    }

    pub(super) fn add(&mut self, m: Mark, k: usize, bits: u64) {
        let Some(run) = self.run_mut(k) else { return };
        let new = bits & !run.marks[m as usize];
        run.marks[m as usize] |= new;
        self.counts[m as usize] += new.count_ones();
    }

    pub(super) fn clear(&mut self, m: Mark, k: usize, bits: u64) {
        let Some(run) = self.run_mut(k) else { return };
        let old = bits & run.marks[m as usize];
        run.marks[m as usize] &= !old;
        self.counts[m as usize] -= old.count_ones();
    }

    /// No page has the mark any more.
    pub(super) fn clear_all(&mut self, m: Mark) {
        if self.any(m) {
            self.each_mut(&mut |run| run.marks[m as usize] = 0);
            self.counts[m as usize] = 0;
        }
    }

    /// Pages with the mark, in the whole object.
    #[inline]
    pub(super) fn count(&self, m: Mark) -> u32 {
        self.counts[m as usize]
    }

    #[inline]
    pub(super) fn any(&self, m: Mark) -> bool {
        self.count(m) != 0
    }

    /// Does a page of `from..to` have the mark?
    pub(super) fn any_in(&self, m: Mark, from: usize, to: usize) -> bool {
        self.any(m) && runs(from, to).any(|(k, mask)| self.bits(m, k) & mask != 0)
    }

    /// Does every page of `from..to` have the mark?
    pub(super) fn all_in(&self, m: Mark, from: usize, to: usize) -> bool {
        runs(from, to).all(|(k, mask)| self.bits(m, k) & mask == mask)
    }

    #[inline]
    pub(super) fn installs(&self, i: usize) -> u32 {
        self.run(i / RUN).map_or(0, |r| u32::from(r.installs[i % RUN]))
    }

    /// Is an install in flight on any page?
    #[inline]
    pub(super) fn installing(&self) -> bool {
        self.installs != 0
    }

    pub(super) fn install_begin(&mut self, i: usize) {
        if let Some(n) = self.run_mut(i / RUN).map(|r| &mut r.installs[i % RUN]) {
            if let Some(more) = n.checked_add(1) {
                *n = more;
                self.installs += 1;
            }
        }
    }

    pub(super) fn install_end(&mut self, i: usize) {
        if let Some(n) = self.run_mut(i / RUN).map(|r| &mut r.installs[i % RUN]) {
            if let Some(less) = n.checked_sub(1) {
                *n = less;
                self.installs -= 1;
            }
        }
    }
}

/// The runs that `from..to` touches, each with the bits of its pages in the range.
pub(super) fn runs(from: usize, to: usize) -> impl Iterator<Item = (usize, u64)> {
    (from / RUN..to.div_ceil(RUN)).filter(move |_| from < to).map(move |k| {
        let lo = from.saturating_sub(k * RUN);
        let hi = (to - k * RUN).min(RUN);
        (k, all_pages(hi) & !all_pages(lo))
    })
}
