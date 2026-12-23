// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The slots of a capability table, in chunks of `CAP_CHUNK_SLOTS`. The first is part of the table. The others are made, and charged
//! to the table's Domain, when no slot of the ones it has is free, and leave with the Domain. A slot never moves.
//!
//! A chunk is published with Release and read with Acquire, so a reader without the lock finds it zeroed. It is unlinked under the
//! table's lock and freed after a grace period: whoever reads another Domain's table without its lock does it in a read section
//! ([`read_section`]). A running task reads its own table without one, because its Domain, and so the chunks, live while it runs.

use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

use super::{CapSlotCell, CapTable, CapType, CaveatBlock, WarrantCell, MAX_CAPS_PER_TASK, SLOT_EXT};
use crate::cap_store::{kmem_charge_atomic, kmem_discharge, KMEM_CAP_TABLE};

/// Slots of a chunk. Without `RCU_QSBR` nothing says when a reader has left, and the table is one chunk.
pub(crate) const SLOTS: usize = {
    let asked = azos_limits::CAP_CHUNK_SLOTS.next_power_of_two();
    if azos_limits::RCU_QSBR && asked < MAX_CAPS_PER_TASK { asked } else { MAX_CAPS_PER_TASK }
};

/// Chunks a table can have beside its first.
pub(crate) const FAR: usize = MAX_CAPS_PER_TASK.div_ceil(SLOTS) - 1;

/// Caveat blocks of a chunk: one per eight slots, at least one.
pub(super) const BLOCKS: usize = if SLOTS / 8 == 0 { 1 } else { SLOTS / 8 };
const _: () = assert!(BLOCKS <= 255, "a block index is 8 bits of the meta word");

const EXTS: usize = if SLOT_EXT { SLOTS } else { 0 };

/// What a Domain is charged for a chunk beside the first.
pub(crate) const FAR_BYTES: u64 = core::mem::size_of::<Far>() as u64;

pub(super) struct Chunk {
    pub(super) slots: [CapSlotCell; SLOTS],
    /// Kconfig CAP_SLOT_EXT: each slot's extension word. Written under the lock before the word that publishes the grant.
    pub(super) ext: [AtomicU64; EXTS],
    /// Each slot's warrant, written as the extension word is.
    pub(super) warrant: [WarrantCell; SLOTS],
    /// The caveats of this chunk's slots whose warrant carries any.
    pub(super) caveats: [CaveatBlock; BLOCKS],
}

impl Chunk {
    pub(super) const EMPTY: Self = Chunk {
        slots: [CapSlotCell::EMPTY; SLOTS],
        ext: [const { AtomicU64::new(0) }; EXTS],
        warrant: [WarrantCell::EMPTY; SLOTS],
        caveats: [CaveatBlock::EMPTY; BLOCKS],
    };
}

/// A chunk of its own memory. All-zero is empty.
#[repr(C)]
pub struct Far {
    head: glue::Head,
    chunk: Chunk,
}

/// What a slot of a chunk the table does not have reads as: free. Nobody writes it: a slot is written with the table's lock held,
/// by a caller that found or made its chunk.
static VOID: Chunk = Chunk::EMPTY;

/// The memory of the chunks and the grace period before it is reused.
#[cfg(target_os = "none")]
mod glue {
    use core::cell::UnsafeCell;

    use azos_mm::cache::Cache;
    use azos_sync::qsbr::{self, RcuHead};

    use super::Far;

    pub type Head = UnsafeCell<RcuHead>;
    static CACHE: Cache<Far> = Cache::new();

    pub type Section = qsbr::ReadGuard<'static>;

    pub fn read() -> Section {
        qsbr::read()
    }

    /// A zeroed chunk; null when memory is refused.
    pub fn make() -> *mut Far {
        CACHE.alloc_zeroed()
    }

    /// # Safety
    /// `p` came from [`make`] and no table links it any more.
    pub unsafe fn retire(p: *mut Far) {
        // SAFETY: the head is the first field, and a chunk is retired once.
        unsafe { qsbr::call_rcu(p.cast(), free) };
    }

    unsafe fn free(head: *mut RcuHead) {
        // SAFETY: a retired chunk after its grace period: no reader is left in it.
        unsafe { CACHE.free(head.cast()) };
    }
}

/// The host's grace period: a retired chunk is filled with words of a live slot and freed when no reader is in a section.
#[cfg(not(target_os = "none"))]
mod glue {
    extern crate std;

    use std::sync::Mutex;
    use std::vec::Vec;

    use super::Far;

    pub type Head = [u64; 0];

    struct Grace {
        readers: usize,
        retired: Vec<usize>,
        freed: usize,
    }

    static GRACE: Mutex<Grace> = Mutex::new(Grace { readers: 0, retired: Vec::new(), freed: 0 });

    fn grace() -> std::sync::MutexGuard<'static, Grace> {
        GRACE.lock().unwrap_or_else(|e| e.into_inner())
    }

    impl Grace {
        fn run(&mut self) {
            if self.readers != 0 {
                return;
            }
            for p in self.retired.drain(..) {
                let words = core::mem::size_of::<Far>() / 8;
                for i in 0..words {
                    // SAFETY: a leaked allocation of `make`, of words; every access to it is of whole words.
                    unsafe { (*(p as *const core::sync::atomic::AtomicU64).add(i)).store(super::POISON, core::sync::atomic::Ordering::Relaxed) };
                }
                self.freed += 1;
            }
        }
    }

    pub struct Section;

    impl Drop for Section {
        fn drop(&mut self) {
            let mut g = grace();
            g.readers -= 1;
            g.run();
        }
    }

    pub fn read() -> Section {
        grace().readers += 1;
        Section
    }

    std::thread_local! {
        /// Chunks this thread may still make.
        pub static ROOM: core::cell::Cell<usize> = const { core::cell::Cell::new(usize::MAX) };
    }

    pub fn make() -> *mut Far {
        if ROOM.get() == 0 {
            return core::ptr::null_mut();
        }
        ROOM.set(ROOM.get().saturating_sub(1));
        let layout = std::alloc::Layout::new::<Far>();
        // SAFETY: `Far` has a size.
        unsafe { std::alloc::alloc_zeroed(layout).cast() }
    }

    pub unsafe fn retire(p: *mut Far) {
        let mut g = grace();
        g.retired.push(p as usize);
        g.run();
    }

    /// Chunks freed so far, and those that wait for a reader.
    pub fn freed() -> (usize, usize) {
        let g = grace();
        (g.freed, g.retired.len())
    }
}

/// A freed chunk's words on the host: a console capability with every right.
#[cfg(not(target_os = "none"))]
const POISON: u64 = super::slot_word::encode(azos_abi::cap::ty::CONSOLE, super::CapPerms::ALL, 1, 0);

/// Hold off the free of any chunk until the answer is dropped: for a read, without its lock, of a table that is not the running
/// task's. Nothing when a table is one chunk.
#[inline(always)]
#[must_use = "the read section ends when it is dropped"]
pub(crate) fn read_section() -> Option<glue::Section> {
    if FAR != 0 { Some(glue::read()) } else { None }
}

/// Host tests: how many chunks were freed and how many wait; and a bound on what this thread may still make.
#[cfg(not(target_os = "none"))]
#[doc(hidden)]
pub fn freed_for_tests() -> (usize, usize) {
    glue::freed()
}

#[cfg(not(target_os = "none"))]
#[doc(hidden)]
pub fn room_for_tests(chunks: usize) {
    glue::ROOM.set(chunks);
}

/// Has nobody written the chunk that stands for the ones a table does not have?
#[cfg(not(target_os = "none"))]
#[doc(hidden)]
pub fn void_is_empty_for_tests() -> bool {
    VOID.slots.iter().all(|c| c.word() == 0) && VOID.caveats.iter().all(CaveatBlock::vacant)
}

/// Where a grant goes: a free slot, the generation it takes and, for a capability with caveats, a block of the slot's chunk (its
/// index + 1; 0 none).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Place {
    pub slot: u32,
    pub generation: u16,
    pub block: u8,
}

impl Place {
    /// No place: no slot has this index.
    pub const NONE: Self = Place { slot: u32::MAX, generation: 0, block: 0 };
}

/// Slot `i`'s place in its chunk.
#[inline(always)]
const fn within(i: usize) -> usize {
    if FAR == 0 { i } else { i % SLOTS }
}

impl CapTable {
    #[inline(always)]
    fn chunk(&self, n: usize) -> Option<&Chunk> {
        let Some(far) = n.checked_sub(1) else { return Some(&self.first) };
        // The entry is a pointer: the index is masked, so a mispredicted check follows no word past the directory.
        let p = azos_limits::nospec::get(&self.far, far)?.load(Ordering::Acquire);
        // SAFETY: a linked chunk is freed after it is unlinked and every reader that could have loaded this pointer left its read
        // section; a caller with the table's lock, or whose Domain owns the table, sees none unlinked.
        unsafe { p.as_ref() }.map(|f| &f.chunk)
    }

    /// Slot `i`, `None` past the table or in a chunk it does not have.
    #[inline(always)]
    pub(super) fn cell(&self, i: usize) -> Option<&CapSlotCell> {
        if FAR == 0 || i < SLOTS {
            azos_limits::nospec::get(&self.first.slots, i)
        } else if i < MAX_CAPS_PER_TASK {
            self.chunk(i / SLOTS)?.slots.get(within(i))
        } else {
            None
        }
    }

    /// The chunk of slot `i`, or one of free slots in place of a chunk the table does not have.
    #[inline(always)]
    fn chunk_of(&self, i: usize) -> &Chunk {
        if FAR == 0 || i < SLOTS { &self.first } else { self.chunk(i / SLOTS).unwrap_or(&VOID) }
    }

    /// The word of slot `i`.
    #[inline(always)]
    pub(super) fn word(&self, i: usize) -> u64 {
        self.chunk_of(i).slots[within(i)].word()
    }

    /// The warrant of slot `i`.
    #[inline(always)]
    pub(super) fn warrant(&self, i: usize) -> &WarrantCell {
        &self.chunk_of(i).warrant[within(i)]
    }

    /// The extension word of slot `i`; `None` without Kconfig CAP_SLOT_EXT.
    #[inline(always)]
    pub(super) fn ext(&self, i: usize) -> Option<&AtomicU64> {
        self.chunk_of(i).ext.get(within(i))
    }

    /// Caveat block `block` (index + 1, as the meta word of slot `i` names it) of slot `i`'s chunk.
    #[inline(always)]
    pub(super) fn block(&self, i: usize, block: usize) -> Option<&CaveatBlock> {
        self.chunk_of(i).caveats.get(block.wrapping_sub(1))
    }

    /// Slots of the chunks the table has.
    #[inline(always)]
    fn slots_made(&self) -> usize {
        ((1 + self.far_made.load(Ordering::Relaxed) as usize) * SLOTS).min(MAX_CAPS_PER_TASK)
    }

    /// The slots a search must look at end here: one past the highest slot ever granted.
    #[inline(always)]
    pub(super) fn live_len(&self) -> usize {
        (self.used.load(Ordering::Acquire) as usize).min(MAX_CAPS_PER_TASK)
    }

    /// The slots a search must look at, a run per chunk with the index of its first.
    #[inline(always)]
    pub(super) fn runs(&self) -> impl Iterator<Item = (usize, &[CapSlotCell])> + '_ {
        (0..=FAR).map_while(|n| self.run_of(n))
    }

    /// The slots of chunk `n` a search must look at and the index of its first; `None` when there are none.
    #[inline(always)]
    pub(super) fn run_of(&self, n: usize) -> Option<(usize, &[CapSlotCell])> {
        let base = n * SLOTS;
        let len = self.live_len().checked_sub(base).filter(|&l| l != 0)?;
        Some((base, &self.chunk(n)?.slots[..SLOTS.min(len)]))
    }

    /// The slots a search must look at, each with its index.
    #[inline(always)]
    pub(super) fn live(&self) -> impl Iterator<Item = (usize, &CapSlotCell)> + '_ {
        self.runs().flat_map(|(base, cells)| cells.iter().enumerate().map(move |(k, c)| (base + k, c)))
    }

    /// One more chunk: the index of its first slot. `None` when the table is as large as it gets, or the Domain's ledger or the
    /// memory manager refuses. The caller holds the table's lock.
    fn grow(&self) -> Option<usize> {
        let n = self.far_made.load(Ordering::Relaxed);
        let entry = self.far.get(n as usize)?;
        let owner = self.owner.load(Ordering::Relaxed);
        if owner != 0 && !kmem_charge_atomic(owner, KMEM_CAP_TABLE, FAR_BYTES) {
            return None;
        }
        let p = glue::make();
        if p.is_null() {
            kmem_discharge(owner, KMEM_CAP_TABLE, FAR_BYTES);
            return None;
        }
        entry.store(p, Ordering::Release);
        self.far_made.store(n + 1, Ordering::Relaxed);
        Some((n as usize + 1) * SLOTS)
    }

    /// Slot `i` has its chunk, made now if it had none. The caller holds the table's lock.
    pub(super) fn reach(&self, i: usize) -> bool {
        while self.slots_made() <= i {
            if self.grow().is_none() {
                return false;
            }
        }
        true
    }

    /// Give back every chunk but the first, and its charge to `owner`. The caller holds the table's lock and has cleared the slots.
    pub(super) fn drop_far(&self, owner: u32) {
        let n = self.far_made.swap(0, Ordering::Relaxed);
        for entry in &self.far[..n as usize] {
            let p = entry.swap(core::ptr::null_mut(), Ordering::AcqRel);
            // SAFETY: the table linked it, and does not any more.
            unsafe { glue::retire(p) };
        }
        if n != 0 && owner != 0 {
            kmem_discharge(owner, KMEM_CAP_TABLE, u64::from(n) * FAR_BYTES);
        }
    }

    /// Every slot of the chunks the table has reads as free, generations included, and no block is any slot's. The caller holds the
    /// table's lock.
    pub(super) fn zero_slots(&self) {
        let chunks = || (0..=self.far_made.load(Ordering::Relaxed) as usize).filter_map(|n| self.chunk(n));
        // Eight stores a turn: one a turn costs three instructions a slot, and a fork and an exit each wipe a table.
        for c in chunks() {
            let mut it = c.slots.chunks_exact(8);
            for eight in &mut it {
                for s in eight {
                    s.0.store(0, Ordering::Relaxed);
                }
            }
            for s in it.remainder() {
                s.0.store(0, Ordering::Relaxed);
            }
        }
        core::sync::atomic::fence(Ordering::Release);
        for c in chunks() {
            c.caveats.iter().for_each(CaveatBlock::wipe);
        }
    }

    /// A slot for one more capability, with a block of its chunk when it has `caveats`. The free slots of the chunks the table has are
    /// taken in turn, from the last one granted on, so a freed slot is granted again as late as they allow; only then does the table
    /// grow. `taken` are places other capabilities of the same transfer have. The caller holds the table's lock until it has granted.
    pub(crate) fn place(&self, caveats: bool, taken: &[Place]) -> Option<Place> {
        let made = self.slots_made();
        let from = (self.free_from.load(Ordering::Relaxed) as usize).min(made);
        let mut spent = usize::MAX;
        let mut fits = |i: usize| {
            let word = self.word(i);
            if !super::slot_word::grantable(word) || taken.iter().any(|t| t.slot as usize == i) {
                return None;
            }
            let mut block = 0;
            if caveats {
                let n = i / SLOTS;
                if n == spent {
                    return None;
                }
                let held = |b: u8| taken.iter().any(|t| t.block == b && t.slot as usize / SLOTS == n);
                let free = self.chunk_of(i).caveats.iter().zip(1u8..).find(|(c, b)| c.vacant() && !held(*b));
                let Some((_, b)) = free else {
                    spent = n;
                    return None;
                };
                block = b;
            }
            Some(Place { slot: u32::try_from(i).ok()?, generation: super::slot_word::next_generation(word)?, block })
        };
        if let Some(p) = (from..made).chain(0..from).find_map(&mut fits) {
            return Some(p);
        }
        loop {
            let base = self.grow()?;
            if let Some(p) = (base..self.slots_made()).find_map(&mut fits) {
                return Some(p);
            }
        }
    }

    /// The vacant caveat block, index + 1, a capability in slot `i` can take.
    pub(super) fn vacant_block(&self, i: usize) -> Option<u8> {
        self.chunk_of(i).caveats.iter().zip(1u8..).find_map(|(c, b)| c.vacant().then_some(b))
    }

    /// Slots a grant could take, the ones of chunks not made yet included. A slot at the top generation waits for the sweep.
    // `inline`: a kernel where nothing calls it carries no copy of it.
    #[inline]
    pub fn free_slots(&self) -> usize {
        let made = self.slots_made();
        (0..made).filter(|&i| super::slot_word::grantable(self.word(i))).count() + (MAX_CAPS_PER_TASK - made)
    }

    /// Capabilities `pred(kind, resource)` accepts, void ones included: as many as `delete_where` would delete.
    pub fn count_where(&self, mut pred: impl FnMut(CapType, u32) -> bool) -> usize {
        let taken = self.live().filter(|(_, c)| CapSlotCell::w_occupied(c.word())).map(|(_, c)| c.load());
        taken.filter(|s| s.is_occupied() && pred(s.ty, s.resource)).count()
    }

    /// Caveat blocks a grant can fill, the ones of chunks not made yet included.
    pub fn free_caveat_blocks(&self) -> usize {
        let made = self.far_made.load(Ordering::Relaxed) as usize;
        let vacant: usize = (0..=made).filter_map(|n| self.chunk(n)).map(|c| c.caveats.iter().filter(|b| b.vacant()).count()).sum();
        vacant + (FAR - made) * BLOCKS
    }

    /// Chunks the table has beside its first.
    pub fn far_chunks(&self) -> usize {
        self.far_made.load(Ordering::Relaxed) as usize
    }
}

/// A table that is not one of the store's (a test's) gives its chunks back when it goes.
#[cfg(not(target_os = "none"))]
impl Drop for CapTable {
    fn drop(&mut self) {
        self.drop_far(0);
    }
}

pub(super) type Directory = [AtomicPtr<Far>; FAR];
pub(super) const NO_FAR: Directory = [const { AtomicPtr::new(core::ptr::null_mut()) }; FAR];
