// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Slots past `SLOTS_INLINE` live in chunk pages the Domain is charged for, past its limit when it has no room.
//! The space lock is the object's lock. `munmap` of slots no mapping names, and a fork of the child's object, write without it. The object never frees a frame.

use core::marker::PhantomData;
use core::num::NonZeroUsize;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use azos_arch::PAGE_SIZE;
use azos_common::error::{KResult, KernelError};

use crate::addr::{virt_to_phys, PhysAddr};
use crate::aspace::{LastAnon, Live, Space};
use crate::cache::Cache;
use crate::slot;
use crate::vmm::{self, TableCharge};
use crate::pmm::{self, PageCell, WordPage};

/// Slots held inside the object (Kconfig `MM_SLOTS_INLINE`).
pub const SLOTS_INLINE: usize = azos_limits::MM_SLOTS_INLINE as usize;
/// Slot words in one chunk page.
pub const PER_CHUNK: usize = PAGE_SIZE / 8;
/// Chunks reached through the object itself, from its first one on: an object
/// within `SLOTS_INLINE + NEAR * PER_CHUNK` pages of its start needs no
/// directory.
pub const NEAR: usize = 4;
/// Chunks of the directory's window below the object's first chunk.
const BELOW: usize = PER_CHUNK / 2;

#[repr(C)]
pub struct AnonObj {
    root: usize,
    /// One reference for the mapping set and one for each walk outside its lock.
    refs: AtomicUsize,
    /// The first page of the inline slots.
    ibase: usize,
    /// The directory page.
    dir: PageCell<PageCell<AtomicU64>>,
    /// Exclusive end of the first child mapping of this object during a fork.
    twin: AtomicUsize,
    near: [PageCell<AtomicU64>; NEAR],
    inline: [AtomicU64; SLOTS_INLINE],
}

pub(crate) static OBJS: Cache<AnonObj> = Cache::new();

/// Where page `i`'s slot lives.
#[derive(Clone, Copy)]
enum Place {
    Inline(usize),
    /// Near chunk, word.
    Near(usize, usize),
    /// Directory entry, word.
    Dir(usize, usize),
}

impl Live<'_> {
    pub(crate) fn pin(self) -> Option<Owned> {
        self.get().refs.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1)).ok()?;
        Some(Owned(self.address(), PhantomData))
    }
}

/// One reference to an anonymous object. Its final holder returns its slot pages to their payer.
#[repr(transparent)]
pub struct Owned(NonZeroUsize, PhantomData<*mut ()>);

impl Owned {
    pub(crate) fn reclaim(last: LastAnon) -> Self {
        Self(last.into_id(), PhantomData)
    }

    pub(crate) fn name(&self) -> NonZeroUsize {
        self.0
    }

    pub fn id(&self) -> usize {
        self.0.get()
    }

    /// The mapping set takes this reference.
    pub(crate) fn hand_over(self) -> usize {
        let id = self.id();
        core::mem::forget(self);
        id
    }
}

impl core::ops::Deref for Owned {
    type Target = AnonObj;

    fn deref(&self) -> &AnonObj {
        Live::held(self).get()
    }
}

/// Only the final reference can return an entry to the cache.
pub(crate) struct LastRef(NonZeroUsize);

impl LastRef {
    pub(crate) fn address(self) -> NonZeroUsize {
        self.0
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        if self.refs.fetch_sub(1, Ordering::AcqRel) != 1 {
            return;
        }
        let far = self.dir.get().into_iter().flatten();
        for chunk in self.near.iter().chain(far).filter_map(PageCell::unhook) {
            free_chunk(self.root, chunk);
        }
        if let Some(dir) = self.dir.unhook() {
            free_chunk(self.root, dir);
        }
        LastRef(self.0).free();
    }
}

impl AnonObj {
    pub(crate) fn initialize(&mut self, root: usize, first: usize) {
        self.root = root;
        *self.refs.get_mut() = 1;
        self.ibase = first;
    }
}

/// A zero-filled object for this space's page numbers, refused if they do not fit.
pub fn create(root: usize, first: usize, pages: usize) -> Option<Owned> {
    let end = first.checked_add(pages)?;
    let o = Owned(crate::cache::alloc_anon(root, first)?, PhantomData);
    o.holds(first, end).then_some(o)
}

pub(crate) enum Twin {
    New { first: usize },
    /// A byte in the first mapping already copied to the child.
    MappedAt(usize),
}

/// The locked set and this exclusive pin must hold the only references before a chunk can be detached.
pub fn take_chunk(space: &mut Space, pin: &mut Owned, c: usize) -> Option<WordPage> {
    if pin.refs.load(Ordering::Acquire) != 2 {
        return None;
    }
    let obj = pin.id();
    let mut records = space.set.as_slice().iter().filter(|m| m.anon_obj() == Some(obj)).peekable();
    records.peek()?;
    let span = PER_CHUNK * PAGE_SIZE;
    let lo = c.checked_mul(span)?;
    if records.any(|m| m.end > lo && m.start / span <= c) {
        return None;
    }
    let r = c.wrapping_sub(pin.ibase / PER_CHUNK);
    let chunk = match pin.near.get(r) {
        Some(near) => near,
        None => pin.dir.get()?.get(r.wrapping_add(BELOW))?,
    };
    chunk.unhook()
}

/// Free a page of slots nothing names any more, its charge back to `root`.
pub fn free_chunk(root: usize, chunk: WordPage) {
    free_page(root, chunk.hand_over());
}

/// [`free_chunk`] for a loan's own page ([`Spare::page`]), which its record names by address and which never holds slots.
pub(crate) fn free_page(root: usize, va: usize) {
    pmm::free_page(PhysAddr::new(virt_to_phys(va)));
    let _ = vmm::table_charge(root, TableCharge::Return);
}

/// Zeroed pages for the chunks a slot install may need, taken before the
/// space's lock is; what the install did not use goes back when this drops.
pub struct Spare {
    root: usize,
    pages: [Option<WordPage>; 2],
    n: usize,
}

impl Spare {
    /// `n` (at most 2) pages charged to `root`, whatever its Domain's limit says: the reservation they serve was admitted.
    /// `OutOfMemory` when the allocator has none: nothing is held then.
    #[inline]
    pub fn take(root: usize, n: usize) -> KResult<Self> {
        let s = Spare { root, pages: [None, None], n: 0 };
        if n == 0 {
            return Ok(s);
        }
        s.fill(n)
    }

    #[cold]
    fn fill(mut self, n: usize) -> KResult<Self> {
        let s = &mut self;
        while s.n < n.min(2) {
            // Canary `slot-chunk-refused-canary`: past the limit the touch is refused.
            let take = if cfg!(feature = "slot-chunk-refused-canary") { TableCharge::Take } else { TableCharge::Promised };
            if !vmm::table_charge(s.root, take) {
                return Err(KernelError::Quota);
            }
            match WordPage::zeroed() {
                Ok(p) => {
                    s.pages[s.n] = Some(p);
                    s.n += 1;
                }
                Err(_) => {
                    let _ = vmm::table_charge(s.root, TableCharge::Return);
                    return Err(KernelError::OutOfMemory);
                }
            }
        }
        Ok(self)
    }

    /// One zeroed page charged to `root`, the caller's to give to [`free_page`].
    pub fn page(root: usize) -> KResult<usize> {
        Self::take(root, 1)?.pop().map(WordPage::hand_over).ok_or(KernelError::OutOfMemory)
    }

    fn pop(&mut self) -> Option<WordPage> {
        self.n = self.n.checked_sub(1)?;
        self.pages[self.n].take()
    }
}

impl Drop for Spare {
    #[inline]
    fn drop(&mut self) {
        if self.n != 0 {
            self.give_back();
        }
    }
}

impl Spare {
    #[cold]
    fn give_back(&mut self) {
        while let Some(page) = self.pop() {
            free_chunk(self.root, page);
        }
    }
}

#[inline(always)]
fn chunk_run(chunk: &PageCell<AtomicU64>, k: usize, n: usize) -> Option<&[AtomicU64]> {
    chunk.get()?.get(k..k.checked_add(n)?)
}

impl AnonObj {
    #[inline(always)]
    fn place(&self, i: usize) -> Option<Place> {
        let j = i.wrapping_sub(self.ibase);
        if j < SLOTS_INLINE {
            return Some(Place::Inline(j));
        }
        let (c, k) = (i / PER_CHUNK, i % PER_CHUNK);
        let r = c.wrapping_sub(self.ibase / PER_CHUNK);
        if r < NEAR {
            return Some(Place::Near(r, k));
        }
        let d = r.wrapping_add(BELOW);
        (d < PER_CHUNK).then_some(Place::Dir(d, k))
    }

    /// Has every page of `[lo, hi)` a place for its slot? A mapping of the
    /// object over those pages may be made only then.
    pub fn holds(&self, lo: usize, hi: usize) -> bool {
        lo < hi && self.place(lo).is_some() && self.place(hi - 1).is_some()
    }

    /// The slot of page `i`, if it has storage yet (none: `Empty`).
    #[inline(always)]
    pub fn slot(&self, i: usize) -> Option<&AtomicU64> {
        let (chunk, k) = match self.place(i)? {
            Place::Inline(j) => return Some(&self.inline[j]),
            Place::Near(r, k) => (&self.near[r], k),
            Place::Dir(d, k) => (&self.dir.get()?[d], k),
        };
        Some(&chunk.get()?[k])
    }

    /// The slots of pages `i..i + n` as one run, when all of them have storage
    /// in one place: the inline slots, or one chunk. `None` otherwise (a run
    /// that crosses from the inline slots into a chunk, a run over the inline
    /// window from below it, or a chunk not there).
    #[inline]
    pub fn run(&self, i: usize, n: usize) -> Option<&[AtomicU64]> {
        let last = i.checked_add(n.checked_sub(1)?)?;
        if i < self.ibase && last >= self.ibase {
            return None;
        }
        match (self.place(i)?, self.place(last)?) {
            (Place::Inline(a), Place::Inline(_)) => self.inline.get(a..a + n),
            (Place::Near(r, k), Place::Near(q, _)) if r == q => chunk_run(&self.near[r], k, n),
            (Place::Dir(d, k), Place::Dir(e, _)) if d == e => chunk_run(&self.dir.get()?[d], k, n),
            _ => None,
        }
    }

    /// The word of page `i`'s slot and the pages a [`Spare`] needs for
    /// [`Self::slot_fill`] of it, read under the space's lock.
    #[inline(always)]
    pub fn look(&self, i: usize) -> (u64, usize) {
        let (chunk, k) = match self.place(i) {
            Some(Place::Inline(j)) => return (self.inline[j].load(Ordering::Relaxed), 0),
            Some(Place::Near(r, k)) => (&self.near[r], k),
            Some(Place::Dir(d, k)) => match self.dir.get() {
                None => return (slot::EMPTY, 2),
                Some(dir) => (&dir[d], k),
            },
            None => return (slot::EMPTY, 0),
        };
        chunk.get().map_or((slot::EMPTY, 1), |w| (w[k].load(Ordering::Relaxed), 0))
    }

    /// Pages a [`Spare`] needs for [`Self::slot_fill`] of page `i`.
    #[inline]
    pub fn missing(&self, i: usize) -> usize {
        self.look(i).1
    }

    /// The slot of page `i`, its storage installed from `spare` when it has
    /// none. Under the space's lock. `None` when `spare` is short or the page
    /// has no place ([`Self::holds`]).
    #[inline]
    pub fn slot_fill(&self, i: usize, spare: &mut Spare) -> Option<&AtomicU64> {
        let (chunk, k) = match self.place(i)? {
            Place::Inline(j) => return Some(&self.inline[j]),
            Place::Near(r, k) => (&self.near[r], k),
            Place::Dir(d, k) => {
                if self.dir.get().is_none() {
                    self.dir.install(spare.pop()?);
                }
                (&self.dir.get()?[d], k)
            }
        };
        if chunk.get().is_none() {
            chunk.install(spare.pop()?);
        }
        Some(&chunk.get()?[k])
    }

    /// Call `f(i, slot)` for every page in `[lo, hi)` that has slot storage.
    pub fn for_each(&self, lo: usize, hi: usize, mut f: impl FnMut(usize, &AtomicU64)) {
        for i in lo..hi {
            if let Some(s) = self.slot(i) {
                f(i, s);
            }
        }
    }

    pub(crate) fn plan_twin(&self, end: usize) -> Twin {
        match self.twin.load(Ordering::Relaxed).checked_sub(1) {
            Some(va) => Twin::MappedAt(va),
            None => {
                self.set_twin(end);
                Twin::New { first: self.ibase }
            }
        }
    }

    /// The exclusive end of the first child's record, or zero when the fork ends.
    pub(crate) fn set_twin(&self, end: usize) {
        self.twin.store(end, Ordering::Relaxed);
    }
}
