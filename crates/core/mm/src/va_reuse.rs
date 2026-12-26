// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Addresses a task gave back. A range waits first, oldest out first, so for a while a stale pointer into it faults; then it is ready,
//! and a later mapping takes it with the page tables that are still there.
//! The lists are fixed: a range that finds no slot in the ready one is lost to the space. That costs addresses, never frames.
//! The caller holds the space's lock, interrupts off, for one call at a time: every call here walks each list a fixed number of times,
//! and what needs more is a loop of calls ([`Returned::give_back`], [`Returned::trim`], [`Returned::release_one`]).

use azos_arch_api::PAGE_SHIFT;

/// Pages `first .. first + pages`, by page number.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Run {
    first: u32,
    pages: u32,
}

impl Run {
    const NONE: Run = Run { first: 0, pages: 0 };

    const fn end(self) -> u32 {
        self.first + self.pages
    }

    const fn between(first: u32, end: u32) -> Run {
        Run { first, pages: end.saturating_sub(first) }
    }

    const fn touches(self, o: Run) -> bool {
        self.first == o.end() || o.first == self.end()
    }

    fn joined(self, o: Run) -> Run {
        Run::between(self.first.min(o.first), self.end().max(o.end()))
    }
}

/// `va` is page-aligned and below 2^44.
const fn page(va: usize) -> u32 {
    (va >> PAGE_SHIFT) as u32
}

const fn address(page: u32) -> usize {
    (page as usize) << PAGE_SHIFT
}

#[derive(Clone, Copy)]
struct Runs<const N: usize> {
    at: [Run; N],
    len: usize,
}

impl<const N: usize> Runs<N> {
    const fn new() -> Self {
        Runs { at: [Run::NONE; N], len: 0 }
    }

    fn list(&self) -> &[Run] {
        &self.at[..self.len]
    }

    fn insert(&mut self, i: usize, r: Run) -> bool {
        if self.len == N {
            return false;
        }
        self.at.copy_within(i..self.len, i + 1);
        self.at[i] = r;
        self.len += 1;
        true
    }

    fn remove(&mut self, i: usize) -> Run {
        let r = self.at[i];
        self.at.copy_within(i + 1..self.len, i);
        self.len -= 1;
        r
    }

    /// `[lo, hi)` leaves every run. One cut in two keeps its longer part when there is no slot for both.
    fn cut(&mut self, lo: u32, hi: u32) {
        let (mut kept, mut split) = (0, None);
        for i in 0..self.len {
            let r = self.at[i];
            let out = r.first >= hi || r.end() <= lo;
            let (below, above) = (Run::between(r.first, lo), Run::between(hi, r.end()));
            let (long, short) = if above.pages > below.pages { (above, below) } else { (below, above) };
            if out || long.pages != 0 {
                self.at[kept] = if out { r } else { long };
                kept += 1;
            }
            // Runs do not overlap, so `[lo, hi)` is inside one of them at most.
            if !out && short.pages != 0 {
                split = Some((kept, short));
            }
        }
        self.len = kept;
        if let Some((i, short)) = split {
            self.insert(i, short);
        }
    }
}

/// `W` ranges that wait, `R` that are ready.
#[derive(Clone, Copy)]
pub struct Returned<const W: usize, const R: usize> {
    /// Oldest first.
    waiting: Runs<W>,
    /// No two of them touch.
    ready: Runs<R>,
}

impl<const W: usize, const R: usize> Returned<W, R> {
    pub const fn new() -> Self {
        Returned { waiting: Runs::new(), ready: Runs::new() }
    }

    pub fn clear(&mut self) {
        self.waiting.len = 0;
        self.ready.len = 0;
    }

    fn all(&self) -> impl Iterator<Item = Run> + '_ {
        self.waiting.list().iter().chain(self.ready.list()).copied()
    }

    fn holding(&self, p: u32) -> Option<Run> {
        self.all().find(|r| r.first <= p && p < r.end())
    }

    /// The task has nothing at `[lo, hi)` any more: one step. `lo` was given back before and keeps its place, or the range from it to
    /// the next that was joins the list. Returns where the rest begins. [`Self::trim`] until it is `false` follows each step.
    pub fn give_back(&mut self, lo: usize, hi: usize, limit: usize) -> usize {
        let (at, hi) = (page(lo), page(hi));
        if let Some(r) = self.holding(at) {
            return address(r.end());
        }
        let end = self.all().map(|r| r.first).filter(|&f| f > at).min().unwrap_or(hi).min(hi);
        self.wait(Run::between(at, end), page(limit));
        address(end)
    }

    /// Neighbours given back in a row share a slot, up to an eighth of the quarantine: a range leaves it whole.
    fn wait(&mut self, run: Run, limit: u32) {
        let last = self.waiting.len.wrapping_sub(1);
        match self.waiting.list().last() {
            Some(l) if l.touches(run) && l.pages + run.pages <= limit / 8 => self.waiting.at[last] = l.joined(run),
            _ => {
                if self.waiting.len == W {
                    self.release_one();
                }
                self.waiting.insert(self.waiting.len, run);
            }
        }
    }

    /// The oldest range is ready if more than `limit` bytes wait; the last one waits alone whatever its length, but with `limit` 0.
    /// `false`: none left the quarantine.
    pub fn trim(&mut self, limit: usize) -> bool {
        self.waiting().0 > page(limit) && (self.waiting.len > 1 || limit == 0) && self.release_one()
    }

    /// The pages that wait, and in how many ranges.
    pub fn waiting(&self) -> (u32, usize) {
        (self.waiting.list().iter().map(|r| r.pages).sum(), self.waiting.len)
    }

    /// The oldest range is ready. `false`: none was waiting.
    pub fn release_one(&mut self) -> bool {
        if self.waiting.len == 0 {
            return false;
        }
        let r = self.waiting.remove(0);
        self.make_ready(r);
        true
    }

    /// `[lo, hi)` was never handed out and now lies between two mappings: ready at once, no pointer into it is stale.
    pub fn add_unused(&mut self, lo: usize, hi: usize) {
        self.make_ready(Run::between(page(lo), page(hi)));
    }

    fn make_ready(&mut self, mut run: Run) {
        while let Some(i) = self.ready.list().iter().position(|r| r.touches(run)) {
            run = self.ready.remove(i).joined(run);
        }
        if self.ready.insert(self.ready.len, run) {
            return;
        }
        let shortest = (0..self.ready.len).min_by_key(|&i| self.ready.at[i].pages);
        if let Some(i) = shortest.filter(|&i| self.ready.at[i].pages < run.pages) {
            self.ready.at[i] = run;
        }
    }

    /// Where `span` bytes fit in the shortest ready range inside `[lo, hi)`.
    pub fn pick(&self, span: usize, lo: usize, hi: usize) -> Option<usize> {
        let fits = |r: &&Run| r.pages >= page(span) && r.first >= page(lo) && r.end() <= page(hi);
        self.ready.list().iter().filter(fits).min_by_key(|r| (r.pages, r.first)).map(|r| address(r.first))
    }

    /// Is every page of `[lo, hi)` in a range given back, waiting or ready? No page is in two of them, so their shares add up.
    pub fn holds(&self, lo: usize, hi: usize) -> bool {
        let (lo, hi) = (page(lo), page(hi));
        self.all().map(|r| Run::between(r.first.max(lo), r.end().min(hi)).pages).sum::<u32>() == hi - lo
    }

    /// `[lo, hi)` is a mapping again.
    pub fn take(&mut self, lo: usize, hi: usize) {
        self.waiting.cut(page(lo), page(hi));
        self.ready.cut(page(lo), page(hi));
    }

    /// What lies ready right below `at` goes back below it: its start. The range may go on above `at`, where the break has met the mmap
    /// area: that part stays.
    pub fn join_below(&mut self, at: usize) -> Option<usize> {
        let at = page(at);
        let i = self.ready.list().iter().position(|r| r.first < at && at <= r.end())?;
        let r = self.ready.at[i];
        self.keep(i, Run::between(at, r.end()));
        Some(address(r.first))
    }

    /// What lies ready from `at` on goes back above it: its end. The part below `at` stays.
    pub fn join_above(&mut self, at: usize) -> Option<usize> {
        let at = page(at);
        let i = self.ready.list().iter().position(|r| r.first <= at && at < r.end())?;
        let r = self.ready.at[i];
        self.keep(i, Run::between(r.first, at));
        Some(address(r.end()))
    }

    /// Of ready range `i` only `part` is left.
    fn keep(&mut self, i: usize, part: Run) {
        if part.pages == 0 {
            self.ready.remove(i);
        } else {
            self.ready.at[i] = part;
        }
    }

    /// Range `i` of them all, and whether it waits.
    pub fn entry(&self, i: usize) -> Option<(Run, bool)> {
        self.all().nth(i).map(|r| (r, i < self.waiting.len))
    }

    /// Add what [`Self::entry`] read from another space, in its order.
    pub fn copy_entry(&mut self, (run, waits): (Run, bool)) {
        if waits {
            self.waiting.insert(self.waiting.len, run);
        } else {
            self.ready.insert(self.ready.len, run);
        }
    }
}

impl<const W: usize, const R: usize> Default for Returned<W, R> {
    fn default() -> Self {
        Self::new()
    }
}
