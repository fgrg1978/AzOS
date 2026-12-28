// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The slots of a capability table, in chunks of `CAP_CHUNK_SLOTS`. The first is part of the table. The others are made, and charged
//! to the table's Domain, when no slot of the ones it has is free, and leave with the Domain. A slot never moves.
//!
//! A table has more slots than its program may fill: the leases of file mappings have [`LEASES`] beside them, wherever in the table.
//!
//! A chunk is published with Release and read with Acquire, so a reader without the lock finds it zeroed. It is unlinked under the
//! table's lock and freed after a grace period: whoever reads another Domain's table without its lock does it in a read section
//! ([`read_section`]). A running task reads its own table without one, because its Domain, and so the chunks, live while it runs.

use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

use super::{ty, CapHandle, CapSlotCell, CapTable, CapType, CaveatBlock, WarrantCell, MAX_CAPS_PER_TASK, SLOT_EXT};
use crate::cap_store::{kmem_charge_atomic, kmem_discharge, KMEM_CAP_TABLE};

/// Leases of file mappings a table takes without a slot of its program's: as many as a Domain may have, if a handle can name them.
const LEASES: usize = {
    let named = (1usize << CapHandle::SLOT_BITS) - MAX_CAPS_PER_TASK;
    if azos_limits::FILE_LEASE_DOMAIN_GROUPS < named { azos_limits::FILE_LEASE_DOMAIN_GROUPS } else { named }
};

/// Slots of a table at its full size.
pub const TABLE_SLOTS: usize = MAX_CAPS_PER_TASK + LEASES;

/// Slots of a chunk. Without `RCU_QSBR` nothing says when a reader has left, and the table is one chunk.
pub(crate) const SLOTS: usize = {
    let asked = azos_limits::CAP_CHUNK_SLOTS.next_power_of_two();
    if azos_limits::RCU_QSBR && asked < TABLE_SLOTS { asked } else { TABLE_SLOTS }
};

/// Chunks a table can have beside its first.
pub(crate) const FAR: usize = TABLE_SLOTS.div_ceil(SLOTS) - 1;

/// Caveat blocks of a chunk: one per eight slots its program can fill, at least one. A lease has no caveats.
pub(super) const BLOCKS: usize = {
    let filled = if SLOTS < MAX_CAPS_PER_TASK { SLOTS } else { MAX_CAPS_PER_TASK };
    if filled / 8 == 0 { 1 } else { filled / 8 }
};
const _: () = assert!(BLOCKS <= 255, "a block index is 8 bits of the meta word");

const EXTS: usize = if SLOT_EXT { SLOTS } else { 0 };
const TOLD: usize = if cfg!(feature = "driver-swap") { SLOTS } else { 0 };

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
    /// Kconfig DRIVER_SWAP: who was told each slot's handle (`told.rs`), beside the generation it was said of.
    told: [AtomicU64; TOLD],
}

impl Chunk {
    pub(super) const EMPTY: Self = Chunk {
        slots: [CapSlotCell::EMPTY; SLOTS],
        ext: [const { AtomicU64::new(0) }; EXTS],
        warrant: [WarrantCell::EMPTY; SLOTS],
        caveats: [CaveatBlock::EMPTY; BLOCKS],
        told: [const { AtomicU64::new(0) }; TOLD],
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

/// A chunk's place in the directory: null, or a chunk [`glue::make`] gave, until [`Link::take`].
pub(super) struct Link(AtomicPtr<Far>);

impl Link {
    const EMPTY: Self = Link(AtomicPtr::new(core::ptr::null_mut()));

    #[inline(always)]
    fn get(&self) -> Option<&Far> {
        // SAFETY: a linked chunk is freed after it is unlinked and every reader that could have loaded this pointer left its read
        // section; a caller with the table's lock, or whose Domain owns the table, sees none unlinked.
        unsafe { self.0.load(Ordering::Acquire).as_ref() }
    }

    /// Put a new chunk here. `false`: memory is refused. The caller holds the table's lock and found no chunk here.
    fn fill(&self) -> bool {
        let p = glue::make();
        if !p.is_null() {
            self.0.store(p, Ordering::Release);
        }
        !p.is_null()
    }

    /// Take the chunk out of the directory: one caller gets it.
    fn take(&self) -> Option<Unlinked> {
        let p = self.0.swap(core::ptr::null_mut(), Ordering::AcqRel);
        (!p.is_null()).then_some(Unlinked(p))
    }

    #[cfg(not(target_os = "none"))]
    pub(super) fn is_empty(&self) -> bool {
        self.0.load(Ordering::Relaxed).is_null()
    }
}

/// A chunk no table links any more, which some readers may still be in. Only [`Link::take`] makes one.
struct Unlinked(*mut Far);

/// The memory of the chunks and the grace period before it is reused.
#[cfg(target_os = "none")]
mod glue {
    use core::cell::UnsafeCell;

    use azos_mm::cache::Cache;
    use azos_sync::qsbr::{self, RcuHead};

    use super::{Far, Unlinked};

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

    /// Free the chunk when no reader is left in it.
    pub fn cut(far: Unlinked) {
        // SAFETY: a chunk of `CACHE` with its head first. It was taken out of its table once, and the callback runs after the grace
        // period, with no reader left in it.
        unsafe { qsbr::call_rcu(far.0.cast(), |head| CACHE.free(head.cast())) };
    }
}

/// The host's grace period: a retired chunk is filled with words of a live slot when no reader is in a section, and never used again.
#[cfg(not(target_os = "none"))]
mod glue {
    extern crate std;

    use std::boxed::Box;
    use std::sync::Mutex;
    use std::vec::Vec;

    use super::{Chunk, Far, Ordering, Unlinked, POISON};

    pub type Head = [u64; 0];

    struct Grace {
        readers: usize,
        linked: Vec<&'static Far>,
        retired: Vec<&'static Far>,
        freed: usize,
    }

    static GRACE: Mutex<Grace> = Mutex::new(Grace { readers: 0, linked: Vec::new(), retired: Vec::new(), freed: 0 });

    fn grace() -> std::sync::MutexGuard<'static, Grace> {
        GRACE.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn poison(c: &Chunk) {
        let slots = c.slots.iter().map(|s| &s.0).chain(&c.ext);
        let warrants = c.warrant.iter().flat_map(|w| [&w.parent, &w.expiry, &w.meta]);
        let caveats = c.caveats.iter().flat_map(|b| [&b.owner, &b.meta].into_iter().chain(&b.arg));
        for word in slots.chain(warrants).chain(caveats) {
            word.store(POISON, Ordering::Relaxed);
        }
    }

    impl Grace {
        fn run(&mut self) {
            if self.readers != 0 {
                return;
            }
            for far in self.retired.drain(..) {
                poison(&far.chunk);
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
        let far: &'static Far = Box::leak(Box::new(Far { head: [], chunk: Chunk::EMPTY }));
        grace().linked.push(far);
        core::ptr::from_ref(far).cast_mut()
    }

    pub fn cut(far: Unlinked) {
        let mut g = grace();
        let i = g.linked.iter().position(|f| core::ptr::eq(*f, far.0));
        let far = g.linked.swap_remove(i.expect("a chunk that is not linked was taken out of a table"));
        g.retired.push(far);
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

/// How many chunks the directory of `t` still names.
#[cfg(not(target_os = "none"))]
#[doc(hidden)]
pub fn linked_for_tests(t: &CapTable) -> usize {
    t.far.iter().filter(|l| !l.is_empty()).count()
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
        azos_limits::nospec::get(&self.far, far)?.get().map(|f| &f.chunk)
    }

    /// Slot `i`, `None` past the table or in a chunk it does not have.
    #[inline(always)]
    pub(super) fn cell(&self, i: usize) -> Option<&CapSlotCell> {
        if FAR == 0 || i < SLOTS {
            azos_limits::nospec::get(&self.first.slots, i)
        } else if i < TABLE_SLOTS {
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

    /// Who was told the handle of slot `i`; `None` without Kconfig DRIVER_SWAP.
    #[cfg(feature = "driver-swap")]
    pub(super) fn told(&self, i: usize) -> Option<&AtomicU64> {
        self.chunk_of(i).told.get(within(i))
    }

    /// Caveat block `block` (index + 1, as the meta word of slot `i` names it) of slot `i`'s chunk.
    #[inline(always)]
    pub(super) fn block(&self, i: usize, block: usize) -> Option<&CaveatBlock> {
        self.chunk_of(i).caveats.get(block.wrapping_sub(1))
    }

    /// Slots of the chunks the table has.
    #[inline(always)]
    fn slots_made(&self) -> usize {
        ((1 + self.far_made.load(Ordering::Relaxed) as usize) * SLOTS).min(TABLE_SLOTS)
    }

    /// The slots a search must look at end here: one past the highest slot ever granted.
    #[inline(always)]
    pub(super) fn live_len(&self) -> usize {
        (self.used.load(Ordering::Acquire) as usize).min(TABLE_SLOTS)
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
        let link = self.far.get(n as usize)?;
        let owner = self.owner.load(Ordering::Relaxed);
        if owner != 0 && !kmem_charge_atomic(owner, KMEM_CAP_TABLE, FAR_BYTES) {
            return None;
        }
        if !link.fill() {
            kmem_discharge(owner, KMEM_CAP_TABLE, FAR_BYTES);
            return None;
        }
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
        self.far[..n as usize].iter().filter_map(Link::take).for_each(glue::cut);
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
            c.told.iter().for_each(|t| t.store(0, Ordering::Relaxed));
        }
    }

    /// The slot that holds `word` was filled, or is free again.
    pub(super) fn note_occupied(&self, word: u64, filled: bool) {
        let n = if CapSlotCell::w_ty_is(word, ty::FILE_MAP) { &self.leased } else { &self.own };
        let was = n.load(Ordering::Relaxed);
        n.store(if filled { was.saturating_add(1) } else { was.saturating_sub(1) }, Ordering::Relaxed);
    }

    /// Slots its program may still fill: the leases past [`LEASES`] are in the others.
    fn own_room(&self) -> usize {
        let past = usize::from(self.leased.load(Ordering::Relaxed)).saturating_sub(LEASES);
        MAX_CAPS_PER_TASK.saturating_sub(usize::from(self.own.load(Ordering::Relaxed)) + past)
    }

    /// The slots a grant looks at when `leased` of the table's are leases. A program with none has `MAX_CAPS_PER_TASK` to go round in.
    fn window(leased: usize) -> usize {
        MAX_CAPS_PER_TASK + leased.min(LEASES)
    }

    /// [`place`](Self::place) for a lease.
    pub(super) fn place_lease(&self) -> Option<Place> {
        let leased = usize::from(self.leased.load(Ordering::Relaxed));
        let at = if leased < LEASES || self.own_room() != 0 { self.place_in(Self::window(leased + 1), false, &[]) } else { None };
        if at.is_none() {
            self.note_no_slot();
        }
        at
    }

    /// A slot for one more capability, with a block of its chunk when it has `caveats`. The free slots of the chunks the table has are
    /// taken in turn, from the last one granted on, so a freed slot is granted again as late as they allow; only then does the table
    /// grow. `taken` are places other capabilities of the same transfer have. The caller holds the table's lock until it has granted.
    pub(crate) fn place(&self, caveats: bool, taken: &[Place]) -> Option<Place> {
        if self.own_room() <= taken.len() {
            return None;
        }
        self.place_in(Self::window(self.leased.load(Ordering::Relaxed).into()), caveats, taken)
    }

    fn place_in(&self, window: usize, caveats: bool, taken: &[Place]) -> Option<Place> {
        let made = self.slots_made().min(window);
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
        while self.slots_made() < window {
            let base = self.grow()?;
            if let Some(p) = (base..self.slots_made().min(window)).find_map(&mut fits) {
                return Some(p);
            }
        }
        None
    }

    /// The vacant caveat block, index + 1, a capability in slot `i` can take.
    pub(super) fn vacant_block(&self, i: usize) -> Option<u8> {
        self.chunk_of(i).caveats.iter().zip(1u8..).find_map(|(c, b)| c.vacant().then_some(b))
    }

    /// Slots a program's grant could take, the ones of chunks not made yet included. A slot at the top generation waits for the sweep.
    // `inline`: a kernel where nothing calls it carries no copy of it.
    #[inline]
    pub fn free_slots(&self) -> usize {
        let window = Self::window(self.leased.load(Ordering::Relaxed).into());
        let made = self.slots_made().min(window);
        let free = (0..made).filter(|&i| super::slot_word::grantable(self.word(i))).count() + (window - made);
        free.min(self.own_room())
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

pub(super) type Directory = [Link; FAR];
pub(super) const NO_FAR: Directory = [Link::EMPTY; FAR];
