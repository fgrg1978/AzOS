// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Slots past `SLOTS_INLINE` live in chunk pages the Domain is charged for, past its limit when it has no room.
//! The space lock is the object's lock. `munmap` of slots no mapping names, and a fork of the child's object, write without it. The object never frees a frame.

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use azos_arch::PAGE_SIZE;
use azos_common::error::{KResult, KernelError};

use crate::addr::{virt_to_phys, PhysAddr};
use crate::aspace::{MmHeld, Space};
use crate::cache::{Boxed, Cache, Keeps};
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
    /// The first page of the inline slots.
    ibase: usize,
    /// The chunk the near pointers and the directory's window are counted from.
    cbase: usize,
    /// The directory page.
    dir: PageCell<PageCell<AtomicU64>>,
    /// The child's object while a fork copies the space (`pager::fork_clone`,
    /// under the group's layout lock): the mappings of one object in the parent
    /// map one object in the child.
    twin: AtomicUsize,
    near: [PageCell<AtomicU64>; NEAR],
    inline: [AtomicU64; SLOTS_INLINE],
}

static OBJS: Cache<AnonObj> = Cache::new();

/// Where page `i`'s slot lives.
#[derive(Clone, Copy)]
enum Place {
    Inline(usize),
    /// Near chunk, word.
    Near(usize, usize),
    /// Directory entry, word.
    Dir(usize, usize),
}

/// The object a mapping names: `h` read from a record of a space whose lock `held` is, or of the caller's space under
/// its group's `mm_lock`.
///
/// # Safety
/// `h` is the object's name in a record that `held` keeps, or the twin of one while its fork runs.
#[inline(always)]
pub(crate) unsafe fn get<'a>(held: &'a impl Keeps<AnonObj>, h: usize) -> &'a AnonObj {
    // SAFETY: forwarded.
    unsafe { OBJS.named(held, h) }
}

/// An object no mapping names: its holder's alone, to map ([`Self::hand_over`]) or to free ([`Self::destroy`]).
#[must_use = "an object dropped here is never freed"]
pub struct Owned(Boxed<AnonObj>);

impl Owned {
    fn new(ibase: usize, cbase: usize) -> Option<Self> {
        let mut o = OBJS.boxed_zeroed()?;
        o.ibase = ibase;
        o.cbase = cbase;
        Some(Self(o))
    }

    /// The object of a handle the records of `_space`, whose lock its exclusive borrow is, no longer name.
    ///
    /// # Safety
    /// `h` was the handle in a record of that space, taken out under this hold of its lock, and this is asked once for it.
    pub(crate) unsafe fn adopt(_space: &mut Space, h: usize) -> Option<Self> {
        // SAFETY: only the records of one space name an object, and a reference to it borrows them or the group's `mm_lock`.
        unsafe { OBJS.adopt(h) }.map(Self)
    }

    /// The handle a mapping names the object by.
    pub fn id(&self) -> usize {
        self.0.id()
    }

    /// A mapping names the object now.
    pub fn hand_over(self) -> usize {
        self.0.hand_over()
    }

    /// Free the object and its slot pages, returning their charge to `root`. What its slots name is not touched (module doc: the leaf sweep frees frames,
    /// the pool's entries go with the space's key).
    pub fn destroy(self, root: usize) {
        let far = self.dir.get().into_iter().flatten();
        for chunk in self.near.iter().chain(far).filter_map(PageCell::unhook) {
            free_chunk(root, chunk);
        }
        if let Some(dir) = self.dir.unhook() {
            free_chunk(root, dir);
        }
        self.free();
    }

    fn free(self) {
        self.0.free();
    }
}

impl core::ops::Deref for Owned {
    type Target = AnonObj;

    fn deref(&self) -> &AnonObj {
        &self.0
    }
}

/// A new object whose pages `first..first + pages` (page numbers: module doc)
/// a first mapping maps, every slot `Empty`. `None` when the cache has no memory.
pub fn create(first: usize, pages: usize) -> Option<Owned> {
    let o = Owned::new(first, first / PER_CHUNK)?;
    if !o.holds(first, first + pages) {
        o.free();
        return None;
    }
    Some(o)
}

/// An empty object whose slots are placed as `o`'s: a fork's child's copy,
/// which holds every page `o` holds.
pub fn create_twin(o: &AnonObj) -> Option<Owned> {
    Owned::new(o.ibase, o.cbase)
}

/// Unhook the chunk of page numbers `c * PER_CHUNK ..` of the object the record at `at` names (the slots of a range no mapping of the
/// object covers any more: all empty), for the caller to free once the space's lock is dropped ([`free_chunk`]).
/// `space` is borrowed whole, so no slot read under this hold of its lock is still lent. A reader without that lock has the group's
/// `mm_lock`, and `_mm` says the caller is the one who has it. The examples at the head of syscall-tests hold both.
pub fn take_chunk(_mm: &MmHeld<'_>, space: &mut Space, at: usize, c: usize) -> Option<WordPage> {
    let (_, o) = space.anon_at(at)?;
    let r = c.wrapping_sub(o.cbase);
    let chunk = match o.near.get(r) {
        Some(near) => near,
        None => o.dir.get()?.get(r.wrapping_add(BELOW))?,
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
                return Err(KernelError::OutOfMemory);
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
        let r = c.wrapping_sub(self.cbase);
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

    /// The twin a fork gave the object, 0 when none (`pager::fork_clone`).
    pub fn twin(&self) -> usize {
        self.twin.load(Ordering::Relaxed)
    }

    pub fn set_twin(&self, h: usize) {
        self.twin.store(h, Ordering::Relaxed);
    }
}
