// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Slots past `SLOTS_INLINE` live in chunk pages charged against the Domain's kernel-memory limit.
//! The space lock is the object's lock. `munmap` of slots no mapping names, and a fork of the child's object, write without it. The object never frees a frame.

use core::ptr::NonNull;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use azos_arch::PAGE_SIZE;
use azos_common::error::{KResult, KernelError};

use crate::addr::{phys_to_virt, virt_to_phys, PhysAddr};
use crate::cache::Cache;
use crate::slot;
use crate::vmm::{self, TableCharge};
use crate::pmm;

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
    /// Kernel address of the directory page, 0 while there is none.
    dir: AtomicUsize,
    /// The child's object while a fork copies the space (`pager::fork_clone`,
    /// under the group's layout lock): the mappings of one object in the parent
    /// map one object in the child.
    twin: AtomicUsize,
    near: [AtomicUsize; NEAR],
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

/// The object a mapping names.
///
/// # Safety
/// `h` is the handle of a live object: read from a mapping of its space with
/// that space's lock held, or the caller's own until it maps it.
#[inline(always)]
pub unsafe fn get<'a>(h: usize) -> &'a AnonObj {
    // SAFETY: per the contract.
    unsafe { &*(h as *const AnonObj) }
}

/// An object no mapping names: its holder's alone, to map ([`Self::hand_over`]) or to free ([`Self::destroy`]).
#[must_use = "an object dropped here is never freed"]
pub struct Owned(NonNull<AnonObj>);

impl Owned {
    fn new(ibase: usize, cbase: usize) -> Option<Self> {
        let p = NonNull::new(OBJS.alloc_zeroed())?;
        // SAFETY: a whole zeroed object of the cache, ours.
        unsafe {
            (*p.as_ptr()).ibase = ibase;
            (*p.as_ptr()).cbase = cbase;
        }
        Some(Self(p))
    }

    /// The object of a handle whose last mapping is gone.
    ///
    /// # Safety
    /// `h` came from [`Self::hand_over`], no mapping names it, and nobody else adopts it.
    pub(crate) unsafe fn adopt(h: usize) -> Option<Self> {
        NonNull::new(h as *mut AnonObj).map(Self)
    }

    /// The handle a mapping names the object by.
    pub fn id(&self) -> usize {
        self.0.as_ptr() as usize
    }

    /// A mapping names the object now.
    pub fn hand_over(self) -> usize {
        self.id()
    }

    /// Free the object and its slot pages, returning their charge to `root`. What its slots name is not touched (module doc: the leaf sweep frees frames,
    /// the pool's entries go with the space's key).
    pub fn destroy(self, root: usize) {
        for c in self.near.iter().map(|c| c.load(Ordering::Acquire)).filter(|&c| c != 0) {
            free_page(root, c);
        }
        if let Some(d) = self.dir() {
            for c in d.iter().map(|c| c.load(Ordering::Acquire) as usize).filter(|&c| c != 0) {
                free_page(root, c);
            }
            free_page(root, self.dir.load(Ordering::Acquire));
        }
        self.free();
    }

    fn free(self) {
        // SAFETY: from this cache, and nobody else has it (the type).
        unsafe { OBJS.free(self.0.as_ptr()) };
    }
}

impl core::ops::Deref for Owned {
    type Target = AnonObj;

    fn deref(&self) -> &AnonObj {
        // SAFETY: a live object of the cache until `destroy` takes `self`.
        unsafe { self.0.as_ref() }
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

/// Free a chunk [`AnonObj::take_chunk`] unhooked, its charge back to `root`.
pub fn free_chunk(root: usize, va: usize) {
    free_page(root, va);
}

fn free_page(root: usize, va: usize) {
    pmm::free_page(PhysAddr::new(virt_to_phys(va)));
    let _ = vmm::table_charge(root, TableCharge::Return);
}

/// Zeroed pages for the chunks a slot install may need, taken before the
/// space's lock is; what the install did not use goes back when this drops.
pub struct Spare {
    root: usize,
    pages: [usize; 2],
    n: usize,
}

impl Spare {
    /// `n` (at most 2) pages charged to `root` within its Domain's limit.
    /// `QuotaRefused` when the limit refuses one, `OutOfMemory` when the
    /// allocator has none: nothing is held then.
    #[inline]
    pub fn take(root: usize, n: usize) -> KResult<Self> {
        let s = Spare { root, pages: [0; 2], n: 0 };
        if n == 0 {
            return Ok(s);
        }
        s.fill(n)
    }

    #[cold]
    fn fill(mut self, n: usize) -> KResult<Self> {
        let s = &mut self;
        while s.n < n.min(2) {
            // Canary `slot-chunk-promised-canary`: charged whatever the
            // Domain's limit says, as a table a first touch needs is.
            let take = if cfg!(feature = "slot-chunk-promised-canary") { TableCharge::Promised } else { TableCharge::Slot };
            if !vmm::table_charge(s.root, take) {
                return Err(KernelError::QuotaRefused);
            }
            match pmm::alloc_page() {
                Ok(p) => {
                    s.pages[s.n] = phys_to_virt(p.as_usize());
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

    /// One zeroed page charged to `root`, the caller's to give to [`free_chunk`].
    pub fn page(root: usize) -> KResult<usize> {
        Self::take(root, 1)?.pop().ok_or(KernelError::OutOfMemory)
    }

    fn pop(&mut self) -> Option<usize> {
        if self.n == 0 {
            return None;
        }
        self.n -= 1;
        Some(core::mem::take(&mut self.pages[self.n]))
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
        while let Some(va) = self.pop() {
            free_page(self.root, va);
        }
    }
}

/// The words of the chunk or directory page at `page`: an object installed it and frees it only with itself, or unhooks it first ([`AnonObj::take_chunk`]). `None`: none there.
#[inline(always)]
fn words<'a>(page: usize) -> Option<&'a [AtomicU64; PER_CHUNK]> {
    // SAFETY: a zeroed page of the allocator, `PER_CHUNK` words, live as said above.
    (page != 0).then(|| unsafe { &*(page as *const [AtomicU64; PER_CHUNK]) })
}

#[inline(always)]
fn chunk_run<'a>(chunk: usize, k: usize, n: usize) -> Option<&'a [AtomicU64]> {
    words(chunk)?.get(k..k.checked_add(n)?)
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

    #[inline(always)]
    fn dir(&self) -> Option<&[AtomicU64; PER_CHUNK]> {
        words(self.dir.load(Ordering::Acquire))
    }

    /// The slot of page `i`, if it has storage yet (none: `Empty`).
    #[inline(always)]
    pub fn slot(&self, i: usize) -> Option<&AtomicU64> {
        let (chunk, k) = match self.place(i)? {
            Place::Inline(j) => return Some(&self.inline[j]),
            Place::Near(r, k) => (self.near[r].load(Ordering::Acquire), k),
            Place::Dir(d, k) => (self.dir()?[d].load(Ordering::Acquire) as usize, k),
        };
        Some(&words(chunk)?[k])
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
            (Place::Near(r, k), Place::Near(q, _)) if r == q => chunk_run(self.near[r].load(Ordering::Acquire), k, n),
            (Place::Dir(d, k), Place::Dir(e, _)) if d == e => chunk_run(self.dir()?[d].load(Ordering::Acquire) as usize, k, n),
            _ => None,
        }
    }

    /// The word of page `i`'s slot and the pages a [`Spare`] needs for
    /// [`Self::slot_fill`] of it, read under the space's lock.
    #[inline(always)]
    pub fn look(&self, i: usize) -> (u64, usize) {
        let (chunk, k) = match self.place(i) {
            Some(Place::Inline(j)) => return (self.inline[j].load(Ordering::Relaxed), 0),
            Some(Place::Near(r, k)) => (self.near[r].load(Ordering::Acquire), k),
            Some(Place::Dir(d, k)) => match self.dir() {
                None => return (slot::EMPTY, 2),
                Some(dir) => (dir[d].load(Ordering::Acquire) as usize, k),
            },
            None => return (slot::EMPTY, 0),
        };
        words(chunk).map_or((slot::EMPTY, 1), |w| (w[k].load(Ordering::Relaxed), 0))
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
        match self.place(i)? {
            Place::Inline(_) => {}
            Place::Near(r, _) => {
                if self.near[r].load(Ordering::Acquire) == 0 {
                    self.near[r].store(spare.pop()?, Ordering::Release);
                }
            }
            Place::Dir(d, _) => {
                if self.dir.load(Ordering::Acquire) == 0 {
                    self.dir.store(spare.pop()?, Ordering::Release);
                }
                let dir = self.dir()?;
                if dir[d].load(Ordering::Acquire) == 0 {
                    dir[d].store(spare.pop()? as u64, Ordering::Release);
                }
            }
        }
        self.slot(i)
    }

    /// Call `f(i, slot)` for every page in `[lo, hi)` that has slot storage.
    pub fn for_each(&self, lo: usize, hi: usize, mut f: impl FnMut(usize, &AtomicU64)) {
        for i in lo..hi {
            if let Some(s) = self.slot(i) {
                f(i, s);
            }
        }
    }

    /// Unhook the chunk of page numbers `c * PER_CHUNK ..` (the slots of a range
    /// no mapping of the object covers any more: all empty), for the caller to
    /// free once the space's lock is dropped ([`free_chunk`]). Under that lock.
    pub fn take_chunk(&self, c: usize) -> Option<usize> {
        let r = c.wrapping_sub(self.cbase);
        let p = if r < NEAR {
            self.near[r].swap(0, Ordering::AcqRel)
        } else {
            let d = r.wrapping_add(BELOW);
            if d >= PER_CHUNK {
                return None;
            }
            self.dir()?[d].swap(0, Ordering::AcqRel) as usize
        };
        (p != 0).then_some(p)
    }

    /// The twin a fork gave the object, 0 when none (`pager::fork_clone`).
    pub fn twin(&self) -> usize {
        self.twin.load(Ordering::Relaxed)
    }

    pub fn set_twin(&self, h: usize) {
        self.twin.store(h, Ordering::Relaxed);
    }
}
