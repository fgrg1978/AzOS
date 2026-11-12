// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::*;

// ── The reclaimer's victims ──────────────────────────────────────────────────

/// Is `w` a leaf whose page the reclaimer may take: a valid 4 KiB user leaf,
/// not shared copy-on-write, not one of a contiguous run (one member of a
/// run cannot change on its own) and not executable: a page of module text
/// (`DOMAIN_MODULE_MAP_X`) is pinned, since it would come back writable and
/// not executable.
#[inline]
fn victim_leaf(w: u64) -> bool {
    let p = ARCH.pte_perms(w);
    ARCH.pte_is_valid(w) && ARCH.pte_is_leaf(w, 0) && p.user && !p.exec && !ARCH.pte_is_cow(w) && !ARCH.pte_is_contig(w)
}

/// A page the reclaimer may take: where it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Victim {
    /// A page of a private anonymous mapping.
    Anon {
        /// The space's page-table root.
        space: usize,
        va: usize,
    },
    /// A page of a shared object that opted in (`ATTR_SWAPPABLE`): the object's
    /// packed reference and the page's number in it.
    Obj { ident: u32, idx: usize },
}

/// The kernel's page-age table (Kconfig `MM_AGING_CHUNKS`): `age_slots` feeds
/// it, [`AnonReclaim`] reads the order of its victims from it.
pub type Ages = aging::AgeTable<{ aging::CHUNKS }>;

/// A store in flight: the page is out of the table, its object's slot holds
/// the `InTransit` marker `ticket` names.
#[derive(Clone, Copy)]
struct Flight {
    space: SpaceRef,
    va: usize,
    frame: PhysAddr,
    /// The leaf word that mapped the page, for a store that does not happen.
    original: u64,
    ticket: u32,
    state: FlightState,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FlightState {
    /// Not stored yet (or refused): the slot holds the marker.
    Out,
    /// The pool holds it and the slot says so.
    Published,
    /// The range was unmapped meanwhile: the slot is not ours any more, the
    /// pool's copy is dropped, the frame is what is left.
    Gone,
}

/// The pages of one Domain, as a reclaim storm's source ([`Reclaimee`]): the
/// resident pages of its address spaces' private anonymous mappings and of the
/// shared objects charged to it that opted in, oldest generation first
/// ([`aging::AgeTable::pick`]: the Accessed bit through [`age_slots`] and
/// [`age_objects`], four generations, address order inside one), skipping the
/// ones the compressor gave up on until they are touched.
///
/// Per victim: `next` finds it, `unmap` takes it out of its object (a private
/// page: its slot turns into an `InTransit` marker, its leaf is cleared and the
/// translation shot down on every hart; a shared object's: every recorded
/// mapping loses its leaf and the page goes in transit,
/// [`memobj::memobj_swap_take`]), `store` compresses it into the pool and
/// publishes that (a `Compressed` marker, or the object's `out` bit), `free`
/// frees the frame (or `keep` puts the page back and, for one whose range or
/// object ended meanwhile, frees the frame). A fault on the page meanwhile
/// waits ([`resolve_fault`]).
///
/// What it never offers or takes: a file mapping's page; a page shared with
/// another space (a fork's copy-on-write sharing, counted in the frame's
/// reference count); a page of a block promoted to one superpage or of a
/// contiguous run; any page of a space with a fork walking it; a shared object
/// that did not opt in, or that any mapper pins (`memobj`, "Swappable objects").
/// A Domain on a `mem = "locked"` row, and a real-time hart, are the storm's
/// gate (`PageBudget::storm_begin`), not asked here; a real-time task's pages
/// are committed eagerly and have no mapping, so they are not offered either.
pub struct DomainReclaim<'a> {
    spaces: &'a [Option<SpaceRef>],
    /// The Domain's key, which the shared objects charged to it name.
    key: u32,
    owner: usize,
    ages: &'a mut Ages,
    cursor: aging::Cursor,
    flight: Option<Flight>,
    held: Option<ObjFlight>,
    /// The last objects a pinned mapper kept this storm from, so each is
    /// recorded once ([`Rule::ReclaimSkip`]).
    skipped: [u32; SKIPPED_MEMORY],
    skipped_at: usize,
}

/// Objects remembered as skipped; past that the oldest is forgotten.
const SKIPPED_MEMORY: usize = 16;

/// A shared object's page in a store: its frame is the reclaimer's.
#[derive(Clone, Copy)]
struct ObjFlight {
    ident: u32,
    idx: usize,
    frame: PhysAddr,
    state: FlightState,
}

impl<'a> DomainReclaim<'a> {
    /// A source over `spaces` (the Domain's threads' address spaces, each
    /// once; a `None` is skipped) and the shared objects charged to Domain
    /// `key`, whose pool entries are charged to Domain slot `owner`; `ages` is
    /// the table [`age_slots`] and [`age_objects`] fed.
    pub fn new(spaces: &'a [Option<SpaceRef>], key: u32, owner: usize, ages: &'a mut Ages) -> Self {
        DomainReclaim {
            spaces,
            key,
            owner,
            ages,
            cursor: aging::Cursor::default(),
            flight: None,
            held: None,
            skipped: [0; SKIPPED_MEMORY],
            skipped_at: 0,
        }
    }

    /// The space of the source whose root is `root`.
    fn space_of(&self, root: usize) -> Option<SpaceRef> {
        self.spaces.iter().flatten().copied().find(|r| r.root() == root)
    }

    /// End the flight: the space counts one store fewer, the waiters are woken.
    fn finish(f: Flight) {
        if let Some(mut sp) = f.space.lock().filter(|sp| sp.recorded) {
            sp.reclaiming = sp.reclaiming.saturating_sub(1);
        }
        RECLAIMING.fetch_sub(1, Ordering::AcqRel);
        store_ended();
    }

    /// The slot of the flight's page, under the space's lock (`sp`, which the
    /// caller holds): `None` when no anonymous mapping holds the page any more
    /// (the range was unmapped meanwhile).
    fn slot_of<'t>(sp: &'t Space, f: &Flight) -> Option<&'t AtomicU64> {
        anon_slot(sp, f.va)
    }

    /// The flight's page's leaf entry, under the space's lock: `None` when the
    /// space has no records or no table there.
    fn leaf_of<'t>(sp: &'t Space, f: &Flight) -> Option<&'t AtomicU64> {
        if !sp.recorded {
            return None;
        }
        let p = vmm::walk(f.space.root(), f.va, false).ok()?;
        // SAFETY: an aligned entry of a live table page: the space has
        // records, and `forget` (which precedes the teardown of its tables)
        // takes the lock the caller holds.
        Some(unsafe { &*(p as *const AtomicU64) })
    }
}

/// The slot of the anonymous page at `va` of the space whose records are `sp`
/// (its lock held): `None` outside every anonymous mapping, or while the page
/// has no slot storage (an `Empty` slot).
pub(super) fn anon_slot(sp: &Space, va: usize) -> Option<&AtomicU64> {
    if !sp.recorded {
        return None;
    }
    let (m, o) = sp.anon_at(va)?;
    o.slot(m.page_index(va))
}

impl Reclaimee for DomainReclaim<'_> {
    type Victim = Victim;

    fn next(&mut self) -> Option<Victim> {
        let (spaces, key) = (self.spaces, self.key);
        let (holder, page) = self.ages.pick(&mut self.cursor, |s| match memobj::container_ident(s as u64) {
            Some(_) => memobj::memobj_swap_owned(s as u64, key),
            None => spaces.iter().flatten().any(|r| r.root() == s),
        })?;
        Some(match memobj::container_ident(holder as u64) {
            Some(ident) => Victim::Obj { ident, idx: page },
            None => Victim::Anon { space: holder, va: page * PAGE_SIZE },
        })
    }

    fn unmap(&mut self, v: Victim) -> bool {
        match v {
            Victim::Anon { space, va } => self.unmap_anon(space, va),
            Victim::Obj { ident, idx } => self.unmap_obj(ident, idx),
        }
    }

    fn store(&mut self, v: Victim) -> Result<u32, zpool::Error> {
        match v {
            Victim::Anon { .. } => self.store_anon(),
            Victim::Obj { .. } => self.store_obj(),
        }
    }

    fn free(&mut self, v: Victim) {
        match v {
            Victim::Anon { .. } => self.free_anon(),
            Victim::Obj { .. } => self.free_obj(),
        }
    }

    fn keep(&mut self, v: Victim) {
        match v {
            Victim::Anon { .. } => self.keep_anon(),
            Victim::Obj { .. } => self.keep_obj(),
        }
    }
}

impl DomainReclaim<'_> {
    fn unmap_obj(&mut self, ident: u32, idx: usize) -> bool {
        debug_assert!(self.held.is_none());
        let frame = match memobj::memobj_swap_take(ident, idx, self.key) {
            memobj::Take::Frame(frame) => frame,
            memobj::Take::Pinned { mapper, pages } => {
                self.note_skip(ident, mapper, pages);
                return false;
            }
            memobj::Take::Not => return false,
        };
        self.held = Some(ObjFlight { ident, idx, frame: PhysAddr::new(frame), state: FlightState::Out });
        true
    }

    /// The storm left object `ident` alone for its pinned `mapper`: one record
    /// per object (the storm offers its pages one by one).
    ///
    /// Canaries `swap-skip-unrecorded-canary`: no record; `swap-skip-every-page-canary`:
    /// one per page offered.
    fn note_skip(&mut self, ident: u32, mapper: u32, pages: usize) {
        let seen = self.skipped.contains(&ident) && !cfg!(feature = "swap-skip-every-page-canary");
        if seen || cfg!(feature = "swap-skip-unrecorded-canary") {
            return;
        }
        self.skipped[self.skipped_at] = ident;
        self.skipped_at = (self.skipped_at + 1) % SKIPPED_MEMORY;
        azos_decision::record(
            azos_decision::Rule::ReclaimSkip,
            azos_decision::Verdict::Refuse,
            self.key,
            [u64::from(ident), u64::from(mapper), pages as u64],
        );
    }

    fn store_obj(&mut self) -> Result<u32, zpool::Error> {
        let Some(f) = self.held.as_mut() else { return Err(zpool::Error::Incompressible) };
        let container = memobj::pool_container(f.ident);
        let (bytes, gen) = match zpool_store_at(self.owner, container, f.idx as u64, f.frame) {
            Ok(stored) => stored,
            Err(e) => {
                if e == zpool::Error::Incompressible {
                    self.ages.mark_incompressible(container as usize, f.idx);
                }
                return Err(e);
            }
        };
        if memobj::memobj_swap_publish(f.ident, f.idx) {
            f.state = FlightState::Published;
            // A fault that found the page in transit sleeps until a store ends.
            store_ended();
            return Ok(bytes as u32);
        }
        // The object ended while the page was being stored: nobody can ask for
        // this copy.
        if !cfg!(feature = "swap-gone-entry-kept-canary") {
            with_pool(|p| p.remove_if(container, f.idx as u64, gen));
        }
        f.state = FlightState::Gone;
        Err(zpool::Error::Incompressible)
    }

    fn free_obj(&mut self) {
        if let Some(f) = self.held.take() {
            self.ages.evicted(memobj::pool_container(f.ident) as usize, f.idx);
            let _ = pmm::free_page(f.frame);
        }
    }

    fn keep_obj(&mut self) {
        let Some(f) = self.held.take() else { return };
        // The frame is the object's again unless the object ended meanwhile;
        // no leaf is written, the next access faults and installs it.
        let back = f.state == FlightState::Out && memobj::memobj_swap_put_back(f.ident, f.idx, f.frame.as_usize());
        if !back {
            let _ = pmm::free_page(f.frame);
        }
        store_ended();
    }

    fn unmap_anon(&mut self, root: usize, va: usize) -> bool {
        debug_assert!(self.flight.is_none());
        let Some(space) = self.space_of(root) else { return false };
        // A reservation's frames are handed out in order and the block is
        // promoted when the last is in; a page that leaves and comes back in
        // another frame must not be the run's. Outside the space's lock (the
        // reservations' lock is never taken under it).
        break_range(root, va, va + PAGE_SIZE);
        let ticket = TICKET.fetch_add(1, Ordering::Relaxed);
        RECLAIMING.fetch_add(1, Ordering::AcqRel);
        let taken = space.lock().and_then(|mut sp| Self::take_out_locked(&mut sp, root, va, ticket));
        let Some((frame, original)) = taken else {
            RECLAIMING.fetch_sub(1, Ordering::AcqRel);
            return false;
        };
        // No hart may write the frame once this returns; until it does one
        // can still, through a translation it cached.
        crate::vmm::user_shootdown(root, va, PAGE_SIZE);
        self.flight = Some(Flight { space, va, frame, original, ticket, state: FlightState::Out });
        true
    }

    fn store_anon(&mut self) -> Result<u32, zpool::Error> {
        let Some(f) = self.flight.as_mut() else { return Err(zpool::Error::Incompressible) };
        let (bytes, gen) = match zpool_store(self.owner, f.space.key(), f.va, f.frame) {
            Ok(stored) => stored,
            Err(e) => {
                // The coder gave up on the bytes: not offered again until the
                // page is touched (a storm would unmap and shoot it down for
                // the same answer).
                if e == zpool::Error::Incompressible {
                    self.ages.mark_incompressible(f.space.root(), f.va / PAGE_SIZE);
                }
                return Err(e);
            }
        };
        let published = f.space.lock().is_some_and(|mut sp| match Self::slot_of(&sp, f) {
            // The range is still mapped: `release_range` takes the mapping out
            // before it drops the pool's pages of it, so a publish that finds
            // the mapping here is followed by that drop and the slot's clear,
            // and one that does not was preceded by them.
            Some(slot) if zpool::publish(&SlotWords, slot, f.ticket, PageMarker::Compressed, gen) => {
                sp.committed = sp.committed.saturating_sub(1);
                true
            }
            _ => false,
        });
        if published {
            f.state = FlightState::Published;
            return Ok(bytes as u32);
        }
        // The range was unmapped (or the space ended) while the page was
        // being stored: nobody can ask for this copy.
        let (obj, pg) = zkey(f.space.key(), f.va);
        with_pool(|p| p.remove_if(obj, pg, gen));
        f.state = FlightState::Gone;
        // Not stored, not a refusal of the pool: the storm goes on, and
        // `keep` frees the frame. (`Incompressible` is the one answer that
        // does not end a storm.)
        Err(zpool::Error::Incompressible)
    }

    fn free_anon(&mut self) {
        if let Some(f) = self.flight.take() {
            self.ages.evicted(f.space.root(), f.va / PAGE_SIZE);
            let _ = pmm::free_page(f.frame);
            Self::finish(f);
        }
    }

    fn keep_anon(&mut self) {
        let Some(f) = self.flight.take() else { return };
        // The slot first, then the leaf, both under the lock: a fault that
        // finds the slot `InTransit` waits, so nothing installed a leaf here,
        // and a slot that is not this store's any more gets no leaf at all.
        let back = f.state == FlightState::Out
            && f.space.lock().is_some_and(|mut sp| {
                let Some(slot) = Self::slot_of(&sp, &f) else { return false };
                let leaf = Self::leaf_of(&sp, &f);
                let put = slot::put_back_page(slot, f.ticket, f.frame.as_usize(), || {
                    leaf.is_some_and(|l| {
                        crate::pt::pt_cas(l, ARCH.pte_empty(), f.original).is_ok()
                    })
                });
                // An emptied slot is a reserved page that is not committed.
                if put == slot::PutBack::Emptied {
                    sp.committed = sp.committed.saturating_sub(1);
                }
                put == slot::PutBack::Back
            });
        if back {
            ARCH.flush_tlb_page(f.va);
        } else {
            // The page is gone (unmapped meanwhile): the frame was never
            // anyone else's.
            let _ = pmm::free_page(f.frame);
        }
        Self::finish(f);
    }

    /// Under the space's lock (`sp`): check the page again, turn its slot into
    /// the `InTransit` marker and clear its leaf. The frame and the leaf word
    /// it held.
    fn take_out_locked(sp: &mut Space, root: usize, va: usize, ticket: u32) -> Option<(PhysAddr, u64)> {
        if !sp.recorded {
            return None;
        }
        // A fork walks the space: the pages it passes must stay.
        if sp.forking != 0 || vmm::write_would_enter_kernel_table(root, va) {
            return None;
        }
        // A leaf of 4 KiB: a promoted block's level-1 word is no page of ours
        // (promotion runs under this lock, so the answer holds).
        if vmm::leaf_level(root, va) != Some(0) {
            return None;
        }
        let slot = anon_slot(sp, va)?;
        let p = vmm::walk(root, va, false).ok()?;
        // SAFETY: an aligned entry of a live table page (the space has a slot).
        let leaf = unsafe { &*(p as *const AtomicU64) };
        let w = leaf.load(Ordering::Acquire);
        let frame = ARCH.pte_phys(w);
        // Shared with another space (a fork, a copy-on-write sibling), not a
        // frame the allocator tracks, or not the frame the slot names: not ours
        // to free.
        if !victim_leaf(w)
            || slot::frame_of(slot.load(Ordering::Acquire)) != Some(frame)
            || pmm::desc_of(frame).is_none()
            || crate::cow_table::page_is_shared(frame)
        {
            return None;
        }
        zpool::take_out(&SlotWords, slot, ticket).ok()?;
        // The leaf may have changed since the read (the hardware's Accessed or
        // Dirty bit): the page stays.
        if crate::pt::pt_cas(leaf, w, ARCH.pte_empty()).is_err() {
            slot.store(slot::frame(frame), Ordering::Release);
            return None;
        }
        sp.reclaiming += 1;
        Some((PhysAddr::new(frame), w))
    }
}

/// One aging pass over the anonymous objects of the space `r`, for Domain slot
/// `owner`: feed `ages` (between `AgeTable::begin` and `end` of the caller) the
/// pages the reclaimer could take now and the ones used since the last pass.
/// Which pages are resident comes from the object's slots ([`slot::frame_of`]),
/// never from a page-table entry: a slot names a frame exactly when the
/// reclaimer may offer the page, and a leaf is only a cache of it. The one
/// fact the slots cannot give is a leaf larger than a page (a promoted block,
/// which `take_out_locked` refuses): a window inside one is not offered. The
/// Accessed bit lives in the leaf, so the harvest (`Mmu::harvest_accessed`)
/// reads and clears it for the pages the slots named, each 64-page window with
/// the space's lock held: it clears bits in the page tables, and a table freed
/// under it would be a stray write into a frame the allocator has reissued;
/// `forget` takes this lock before the space's tables go, so a space that has
/// records here has them. The mapping list is read a few records at a time; a
/// record added or cut meanwhile only makes this look at a page twice or not at
/// all, and aging is a hint.
///
/// `false`: a chunk did not fit in the table (`MM_AGING_CHUNKS`).
pub fn age_slots(r: SpaceRef, owner: usize, ages: &mut Ages) -> bool {
    if aging::CHUNKS == 0 {
        return true;
    }
    let mut maps = [Mapping::anon(0, 0, false, 0, 0); FORK_BATCH];
    let span = aging::WINDOW * PAGE_SIZE;
    let mut fit = true;
    let mut at = 0;
    loop {
        let n = mappings_from(r, at, &mut maps);
        if n == 0 {
            return fit;
        }
        at += n;
        fit &= age_mappings(r, owner, ages, &maps[..n], span);
    }
}

/// One aging pass over the shared objects charged to the Domain `key`, for its
/// slot `owner`, as [`age_slots`] does for its private mappings: the objects'
/// slots say what is resident, and every recorded mapping of an object is
/// asked for the Accessed bits of its pages (the object's holders are its
/// reverse map). `false`: a chunk did not fit in the table.
pub fn age_objects(key: u32, owner: usize, ages: &mut Ages) -> bool {
    if aging::CHUNKS == 0 {
        return true;
    }
    let harvest = |root: usize, va: usize, pages: usize| ARCH.harvest_accessed(root, va, pages);
    let mut fit = true;
    let mut from = 0;
    while let Some(o) = memobj::memobj_age_next(key, from, &harvest) {
        from = o.next;
        fit &= ages.observe(owner, memobj::pool_container(o.ident) as usize, 0, bits(0, o.pages), o.resident, o.accessed);
    }
    fit
}

/// The resident pages of the window of `span` bytes at `base`, in the bits of
/// `scope`, and the ones the harvest found used: both read with the space's
/// lock held. `None`: the space ended.
fn look_window(r: SpaceRef, base: usize, first: usize, last: usize, obj: usize) -> Option<(u64, u64)> {
    let sp = r.lock().filter(|sp| sp.recorded)?;
    let (m, o) = sp.anon_at(base + first * PAGE_SIZE).filter(|(m, _)| m.anon_obj() == Some(obj))?;
    let mut resident = 0u64;
    for i in first..last {
        let va = base + i * PAGE_SIZE;
        if va < m.start || va >= m.end {
            continue;
        }
        let frame = slot::frame_of(o.look(m.page_index(va)).0);
        // Canary `age-slots-ignored-canary`: every page of the window counts as
        // resident, whatever its slot says.
        if frame.is_some_and(|f| pmm::desc_of(f).is_some() && !crate::cow_table::page_is_shared(f))
            || cfg!(feature = "age-slots-ignored-canary")
        {
            resident |= 1 << i;
        }
    }
    if resident == 0 || vmm::leaf_level(r.root(), base + resident.trailing_zeros() as usize * PAGE_SIZE) != Some(0) {
        return Some((0, 0));
    }
    // Only the span that holds them: the Accessed bit of a page another
    // mapping owns is not ours to clear.
    let (lo, hi) = (resident.trailing_zeros() as usize, 64 - resident.leading_zeros() as usize);
    Some((resident, ARCH.harvest_accessed(r.root(), base + lo * PAGE_SIZE, hi - lo) << lo))
}

/// [`age_slots`] over `maps`: `false` when a chunk did not fit.
fn age_mappings(r: SpaceRef, owner: usize, ages: &mut Ages, maps: &[Mapping], span: usize) -> bool {
    let root = r.root();
    let mut fit = true;
    for reg in maps {
        let Some(obj) = reg.anon_obj() else { continue };
        let mut base = reg.start & !(span - 1);
        while base < reg.end {
            // The pages of this window inside the mapping.
            let first = reg.start.max(base).div_ceil(PAGE_SIZE) - base / PAGE_SIZE;
            let last = reg.end.min(base + span).div_ceil(PAGE_SIZE) - base / PAGE_SIZE;
            let scope = bits(first, last);
            let Some((resident, accessed)) = look_window(r, base, first, last, obj) else { return fit };
            let vpn = base / PAGE_SIZE;
            match u32::try_from(vpn >> aging::WINDOW_SHIFT) {
                Ok(chunk) => fit &= ages.observe(owner, root, chunk, scope, resident, accessed),
                Err(_) => fit = false,
            }
            base += span;
        }
    }
    fit
}

/// Bits `[first, last)` of a `u64`.
fn bits(first: usize, last: usize) -> u64 {
    let upto = if last >= 64 { u64::MAX } else { (1u64 << last) - 1 };
    upto & !((1u64 << first) - 1)
}

/// Reservation slots: one per task slot up to 64 (a reservation is a block of
/// an address space with a fault in flight in it; the pool runs out long
/// before the task table does, and a fault that finds it full takes a plain
/// page). None when reservations are off.
const RESV_SLOTS: usize = if !resv::ENABLED {
    0
} else if (azos_limits::MAX_TASKS as usize) < 8 {
    8
} else if (azos_limits::MAX_TASKS as usize) > 64 {
    64
} else {
    azos_limits::MAX_TASKS as usize
};

/// The reservations. Taken for lookups and bit flips only, IRQ-safe, never
/// held across the page allocator, a zero, or a space's lock.
static RESVS: SpinLock<ResvTable<RESV_SLOTS>> = SpinLock::new(ResvTable::new());

/// Free blocks the allocator must still have for a new reservation: a
/// reservation is a bet that its whole block gets used, not worth placing
/// while memory is tight.
const RESV_MIN_FREE_BLOCKS: usize = 4;

/// Give the frames of a broken reservation that no thread holds back to the
/// allocator.
fn release_unused(r: resv::Resv) {
    for pa in r.unused() {
        let _ = pmm::free_page(PhysAddr::new(pa));
    }
}

/// Break every reservation of `root` whose block overlaps `[s, e)`.
pub(super) fn break_range(root: usize, s: usize, e: usize) {
    if !resv::ENABLED {
        return;
    }
    loop {
        let r = RESVS.lock_irqsave().take_overlapping(root, s, e);
        match r {
            Some(r) => release_unused(r),
            None => return,
        }
    }
}

/// Before a fork copies the space `r` (`cow::fork_cow_shared_held`, then
/// [`fork_clone`]): wait for the stores in flight in it to end and keep the
/// reclaimer from starting more, stop any block of it being promoted, break its
/// reservations, and split the blocks already promoted (the clone shares 4 KiB
/// leaves only). `false`: a block could not be split, the fork is to be
/// refused. Call [`fork_end`] after the clone either way. Free for a space
/// without mappings. Forks of one space may overlap (threads forking at once):
/// the space counts them, and promotion and reclaim resume when the last is over.
///
/// A page in transit is in no frame the clone can share and not yet in the pool
/// the child is given a share of; it is the one state a fork cannot copy, which
/// is why it is waited out and not skipped. The wait sleeps (a fork runs in a
/// syscall, outside every lock of this module).
pub fn fork_begin(r: SpaceRef) -> bool {
    if !reclaim_hold(r) {
        return true;
    }
    if !resv::ENABLED {
        return true;
    }
    // A promotion that passed its checks before the flag went up finished
    // under the space's lock, which the block above took after it.
    break_root(r.root());
    vmm::demote_all_user_megas(r.root())
}

/// The fork of `r` is over (its walk, and the clone of its mappings into the
/// child's, [`fork_clone`]): the parent's pages are copy-on-write, so nothing
/// of it can be promoted until it is filled afresh, and the reclaimer may take
/// pages of it again and its faults restore them.
pub fn fork_end(r: SpaceRef) {
    reclaim_release(r);
}

/// A fork's hold on its parent's space ([`fork_begin`] to [`fork_end`]), from
/// its walk until the child's mappings are cloned: while it lives the
/// reclaimer takes no page of the parent and no restore of the parent installs
/// (one decided before the hold is refused at its install and waits), so the
/// clone of the parent's objects ([`fork_clone`]) finds every page out of
/// memory still out, behind the marker the pool's share names. Dropping it is
/// the fork's end.
pub struct ForkHold(Option<SpaceRef>);

impl ForkHold {
    /// A hold on `r`, whose [`fork_begin`] succeeded (none: a root without
    /// records).
    pub(crate) fn new(r: Option<SpaceRef>) -> Self {
        // Canary `fork-hold-canary`: the hold ends with the walk, so a
        // sibling's restore or store runs while the markers are copied.
        if cfg!(feature = "fork-hold-canary") {
            if let Some(r) = r {
                fork_end(r);
            }
            return ForkHold(None);
        }
        ForkHold(r)
    }
}

impl Drop for ForkHold {
    fn drop(&mut self) {
        if let Some(r) = self.0.take() {
            fork_end(r);
        }
    }
}

/// Wait for the stores in flight in `r` to end and keep the reclaimer from
/// starting more until [`reclaim_release`]. Counted, so holds nest and overlap.
/// `false`: the space has no records (no mappings), so nothing is held.
/// Sleeps while a store is in flight: call it outside every lock of this module.
fn reclaim_hold(r: SpaceRef) -> bool {
    loop {
        let seen = MARKER_SEQ.load(Ordering::Acquire);
        {
            let Some(mut sp) = r.lock().filter(|sp| sp.recorded) else { return false };
            if sp.reclaiming == 0 {
                sp.forking += 1;
                return true;
            }
        }
        MARKER_WAIT.wait_if_for(azos_sync::waitstat::Site::PagerStore, || MARKER_SEQ.load(Ordering::Acquire) == seen);
    }
}

fn reclaim_release(r: SpaceRef) {
    if let Some(mut sp) = r.lock().filter(|sp| sp.recorded) {
        sp.forking = sp.forking.saturating_sub(1);
    }
    // The restores that waited for the hold to end.
    store_ended();
}

/// The reclaimer takes no page out of a space for as long as this lives, and
/// none is in flight when it is made ([`reclaim_pause`]).
pub struct ReclaimPause(SpaceRef);

impl Drop for ReclaimPause {
    fn drop(&mut self) {
        reclaim_release(self.0);
    }
}

/// Hold the reclaimer off `r` while its leaves are rewritten in place
/// (`mprotect`): a leaf the reclaimer swaps for its `InTransit` marker between
/// the rewrite's read and its store would be overwritten with a valid leaf on a
/// frame the store then frees, and a store that fails (`keep`) puts back the
/// leaf it took out, with the permission it had then.
pub fn reclaim_pause(r: SpaceRef) -> Option<ReclaimPause> {
    reclaim_hold(r).then_some(ReclaimPause(r))
}

/// Break every reservation of `root`.
pub(super) fn break_root(root: usize) {
    if !resv::ENABLED {
        return;
    }
    loop {
        let r = RESVS.lock_irqsave().take_root(root);
        match r {
            Some(r) => release_unused(r),
            None => return,
        }
    }
}

/// Break the richest reservation of any space, for an allocator that ran dry.
/// `false` when there is none.
pub(super) fn reclaim_reservation() -> bool {
    let r = RESVS.lock_irqsave().take_richest();
    match r {
        Some(r) => {
            release_unused(r);
            true
        }
        None => false,
    }
}

/// Where a faulting page's frame comes from.
#[derive(Clone, Copy)]
pub(super) enum Source {
    /// A page of its own, already zeroed.
    Plain(PhysAddr),
    /// The frame the slot already names (its leaf is missing): nothing to give back.
    Held(PhysAddr),
    /// Frame `idx` of the block's reservation (`run` is the run's base), zeroed.
    Run { run: usize, idx: usize, frame: PhysAddr },
}

impl Source {
    /// A frame whose install did not happen: back to where it came from.
    pub(super) fn give_back(self, root: usize, block: usize) {
        match self {
            Source::Plain(f) => {
                let _ = pmm::free_page(f);
            }
            Source::Held(_) => {}
            Source::Run { run, idx, frame } => {
                // The reservation takes it back; if it is gone, the frame is
                // this thread's to free.
                if !RESVS.lock_irqsave().unclaim(root, block, run, idx) {
                    let _ = pmm::free_page(frame);
                }
            }
        }
    }
}

/// Make a reservation for the block at `block` of `root`, if the block is
/// untouched and memory allows. `true` when the table holds one for the block
/// afterwards (also when another thread made it first).
fn make_reservation(root: usize, block: usize) -> bool {
    if pmm::free_pages() < RESV_MIN_FREE_BLOCKS * resv::BLOCK_PAGES || !vmm::user_block_untouched(root, block) {
        return false;
    }
    // SAFETY: no frame of the run reaches a reader before `claim` hands it out
    // and the fault path zeroes it (`resolve_fault`).
    let Ok(run) = (unsafe { pmm::alloc_contiguous_aligned_uninit(resv::BLOCK_PAGES, resv::BLOCK_SIZE) }) else {
        return false;
    };
    let kept = RESVS.lock_irqsave().insert(root, block, run.as_usize()).is_ok();
    if !kept {
        // Full, or another thread's was in first: ours goes back whole.
        for i in 0..resv::BLOCK_PAGES {
            let _ = pmm::free_page(PhysAddr::new(run.as_usize() + i * PAGE_SIZE));
        }
        return RESVS.lock_irqsave().find(root, block).is_some();
    }
    true
}

/// The frame for the fault at `page` from the block's reservation, making the
/// reservation first when the block qualifies. `None`: take a plain page.
pub(super) fn run_frame(root: usize, page: usize, m: &Mapping) -> Option<Source> {
    let block = resv::block_of(page);
    if m.anon_obj().is_none() || !resv::covers(m.start, m.end, block) {
        return None;
    }
    let idx = resv::index_of(page);
    let mut made = false;
    loop {
        let c = RESVS.lock_irqsave().claim(root, block, idx);
        match c {
            Claim::Frame { run, pa } => {
                let frame = PhysAddr::new(pa);
                // The one zero of this page, outside every lock.
                pmm::zero_frame(frame);
                return Some(Source::Run { run, idx, frame });
            }
            // Another thread holds this page's frame and is about to install
            // it. Not waited for: that thread may be preempted between its
            // claim and its install, and a retry loop here would spin against
            // it on one hart. A plain page races it for the entry; the loser
            // gives its frame back (the reservation takes its own back, and
            // the block then never completes, so it is not promoted).
            Claim::Busy => return None,
            Claim::Installed => return None,
            Claim::None if !made => {
                made = true;
                if !make_reservation(root, block) {
                    return None;
                }
            }
            Claim::None => return None,
        }
    }
}

/// A page of a reservation is installed: when it was the last, swap the
/// block's table for one leaf.
pub(super) fn after_install(r: SpaceRef, block: usize, run: usize, idx: usize, write: bool) {
    let root = r.root();
    let filled = RESVS.lock_irqsave().installed(root, block, run, idx);
    if !matches!(filled, Filled::Complete(_)) {
        return;
    }
    // Under the space's lock: the mapping is still the one whole record that
    // lets a leaf map the block, so no `munmap` or `mprotect` has cut it, and
    // none can start its sweep before the swap is done. The block's slots keep
    // naming its frames, one each.
    let old = r.lock().filter(|sp| sp.recorded).and_then(|sp| {
        let whole = sp.set.find(block).is_some_and(|m| {
            resv::covers(m.start, m.end, block) && m.write == write && m.anon_obj().is_some()
        }) && sp.forking == 0;
        if whole { vmm::promote_user_block(root, block, run, write) } else { None }
    });
    if let Some((l0, flushed)) = old {
        vmm::promote_finish(root, block, l0, flushed);
    }
}

/// Reserve `[start, end)` in the address space `r` as anonymous memory,
/// readable and writable iff `write`: a mapping of the object of the
/// anonymous mapping next to it with the same permission (below or above it,
/// whose record it then folds into), or of a new object of the space's.
/// Commits nothing. `Full` when the space's records are exhausted (or it is
/// no space any more, or no object can be made): the caller commits the range
/// eagerly instead.
///
/// `Overlap` when the range is not vacant: a mapping holds part of it, or
/// something is mapped or marked there in the page table (or reaching it
/// enters a kernel-shared table): the eager path refuses such a range
/// through `map`'s `AlreadyMapped`, and so must a reservation.
pub fn reserve(r: SpaceRef, start: usize, end: usize, write: bool) -> Result<(), MapError> {
    if start >= end {
        return Err(MapError::Invalid);
    }
    if !vmm::user_range_vacant(r.root(), start, end) {
        return Err(MapError::Overlap);
    }
    // The object's page numbers are addresses (`anon_obj` module doc).
    let (lo, hi) = (start / PAGE_SIZE, end / PAGE_SIZE);
    {
        let mut sp = r.lock().ok_or(MapError::Full)?;
        if sp.recorded {
            if sp.set.covered_pages(start, end) != 0 {
                return Err(MapError::Overlap);
            }
            let below = sp.set.ending_at(start).map(|m| m.start);
            let above = sp.set.find(end).filter(|m| m.start == end).map(|m| m.start);
            let beside = below.into_iter().chain(above).find_map(|at| {
                let (m, o) = sp.anon_at(at)?;
                (m.write == write && o.holds(lo, hi)).then_some(m.anon_obj()).flatten()
            });
            if let Some(h) = beside {
                return sp.set.insert(Mapping::anon(start, end, write, h, lo));
            }
        }
    }
    let h = anon_obj::create(lo, hi - lo).ok_or(MapError::Full)?;
    let res = match r.lock() {
        Some(mut sp) => {
            sp.open();
            let res = sp.set.insert(Mapping::anon(start, end, write, h, lo));
            if res.is_err() && sp.set.is_empty() {
                sp.close();
            }
            res
        }
        None => Err(MapError::Full),
    };
    if res.is_err() {
        // SAFETY: never mapped.
        unsafe { anon_obj::destroy(h, r.root()) };
    }
    res
}

/// Reserve `[start, end)` as one piece of a file mapping: pages `off..` of the
/// page-cache object `obj`, readable and writable iff `write`; `shared` is
/// `MAP_SHARED`. Commits nothing, and charges nothing (the caller charges a
/// private mapping as it does `mmap`'s anonymous ones; a shared one is the
/// cache's memory). The mapping counts as one user of `obj`
/// ([`memobj::memobj_paged_region_add_ref`]) until it ends.
///
/// `Overlap` when the page table is not vacant there or a mapping holds part
/// of the range; `Full` when the space's records are exhausted.
pub fn reserve_file(
    r: SpaceRef,
    start: usize,
    end: usize,
    write: bool,
    shared: bool,
    obj: u32,
    off: usize,
) -> Result<(), MapError> {
    if !vmm::user_range_vacant(r.root(), start, end) {
        return Err(MapError::Overlap);
    }
    {
        let mut sp = r.lock().ok_or(MapError::Full)?;
        sp.open();
        let res = sp.set.insert(Mapping::file(start, end, write, shared, obj, off));
        if res.is_err() {
            if sp.set.is_empty() {
                sp.close();
            }
            return res;
        }
    }
    memobj::memobj_paged_region_add_ref(obj);
    Ok(())
}

/// Record `[start, end)` as a mapping of the shared object `obj` (a packed
/// reference): pages `0..` of the object. The caller placed the range, which its placement found vacant, and maps the
/// object's frames in it (before or after this). Charges nothing: the frames
/// are the object's.
///
/// `Overlap` when a mapping holds part of the range; `Full` when the space's
/// records are exhausted.
pub fn reserve_obj(r: SpaceRef, start: usize, end: usize, obj: u32) -> Result<(), MapError> {
    let mut sp = r.lock().ok_or(MapError::Full)?;
    sp.open();
    let res = sp.set.insert(Mapping::obj(start, end, obj, 0));
    if res.is_err() && sp.set.is_empty() {
        sp.close();
    }
    res
}

/// Record `[start, end)` as the physical range at `pa`, cached as `mem`,
/// readable and writable iff `write`; `inherit`: a fork gives the child the
/// same range. The caller placed the range and maps the frames in it after this
/// returns (a failure to map releases the record, which takes the leaves done
/// with it). Charges nothing: the range is the caller's to account for. Never
/// executable: a record carries no execute bit and the exec flip refuses it.
///
/// `Overlap` when a mapping holds part of the range; `Full` when the space's
/// records are exhausted.
pub fn reserve_phys(
    r: SpaceRef,
    start: usize,
    end: usize,
    write: bool,
    pa: usize,
    mem: MemType,
    inherit: bool,
) -> Result<(), MapError> {
    let mut sp = r.lock().ok_or(MapError::Full)?;
    sp.open();
    let res = sp.set.insert(Mapping::phys(start, end, write, pa, mem, inherit));
    if res.is_err() && sp.set.is_empty() {
        sp.close();
    }
    res
}

/// Has a mapping of an object been taken from its holder since `r` last looked
/// for stale records ([`reap_stale`])? One load.
#[inline]
pub fn stale_pending(r: SpaceRef) -> bool {
    r.stale_seen().load(Ordering::Relaxed) != memobj::memobj_stale_epoch()
}

/// Drop the records of `r`'s shared-object mappings that their object no longer
/// books: a MOVE, a revoke or a purge took the mapping's leaves away and left
/// the record to its own space; `dropped` is told each range, for the caller
/// to give its address back. Under the group's layout lock.
pub fn reap_stale(r: SpaceRef, mut dropped: impl FnMut(usize, usize)) {
    let epoch = memobj::memobj_stale_epoch();
    r.stale_seen().store(epoch, Ordering::Relaxed);
    let root = r.root();
    let mut buf = [Mapping::anon(0, 0, false, 0, 0); FORK_BATCH];
    let mut at = 0;
    loop {
        let n = mappings_from(r, at, &mut buf);
        if n == 0 {
            return;
        }
        let mut gone = 0;
        for m in &buf[..n] {
            if let Backing::Obj { obj } = m.backing {
                if !memobj::memobj_books_ref(obj, root, m.start) && release_range(r, m.start, m.end).is_ok() {
                    dropped(m.start, m.end);
                    gone += 1;
                }
            }
        }
        at += n - gone;
    }
}

/// Does any mapping hold a page of `[s, e)`?
pub fn covers(r: SpaceRef, s: usize, e: usize) -> bool {
    r.lock().is_some_and(|sp| sp.recorded && sp.set.covered_pages(s, e) != 0)
}

/// Does `[s, e)` touch a mapping of a shared object?
pub fn has_obj(r: SpaceRef, s: usize, e: usize) -> bool {
    r.lock().is_some_and(|sp| sp.recorded && sp.set.has_obj(s, e))
}

/// Is the one mapping of `r` that starts at `s` the physical range
/// `[s, e)` at `pa`?
pub fn is_phys_range(r: SpaceRef, s: usize, e: usize, pa: usize) -> bool {
    r.lock().is_some_and(|sp| {
        sp.recorded
            && sp.set.find(s).is_some_and(|m| {
                m.start == s && m.end == e && matches!(m.backing, Backing::Phys { .. }) && m.off == pa >> azos_arch_api::PAGE_SHIFT
            })
    })
}

/// Does `[s, e)` touch a physical range?
pub fn has_phys(r: SpaceRef, s: usize, e: usize) -> bool {
    r.lock().is_some_and(|sp| sp.recorded && sp.set.has_phys(s, e))
}

/// Clear the leaves of a mapping of frames another owner holds: the shared
/// file's cache frames, a shared object's, a physical range. The space's sweeps
/// free every user leaf they find, so these are cleared first, with the
/// shootdown and without a free.
///
/// Canary `mm-rmap-missing-canary`: the leaves stay, and the sweep frees the
/// object's frames under its other mappers.
pub(super) fn unmap_shared(root: usize, a: usize, b: usize) {
    if cfg!(feature = "mm-rmap-missing-canary") {
        return;
    }
    vmm::unmap_user_range_keep(root, a, b);
}

/// A file mapping as [`file_regions_in`] reports it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FileRegion {
    pub start: usize,
    pub end: usize,
    pub obj: u32,
    /// The page of the object `start` is.
    pub off: usize,
    pub shared: bool,
}

impl FileRegion {
    /// What an array of them starts as.
    pub const NONE: FileRegion = FileRegion { start: 0, end: 0, obj: 0, off: 0, shared: false };
}

/// The file mappings `[s, e)` touches, into `out`; how many. `Invalid` when
/// the range would cut one (a file mapping goes whole or not at all), `Full`
/// when `out` is too short. Nothing changes.
pub fn file_regions_in(r: SpaceRef, s: usize, e: usize, out: &mut [FileRegion]) -> Result<usize, MapError> {
    let Some(sp) = r.lock().filter(|sp| sp.recorded) else { return Ok(0) };
    let set = &sp.set;
    if !set.whole_cut_ok(s, e) {
        return Err(MapError::Invalid);
    }
    let mut n = 0;
    for m in set.as_slice() {
        if let Backing::File { obj, shared } = m.backing {
            if m.start < e && s < m.end {
                if n == out.len() {
                    return Err(MapError::Full);
                }
                out[n] = FileRegion { start: m.start, end: m.end, obj, off: m.off, shared };
                n += 1;
            }
        }
    }
    Ok(n)
}

/// Does `[s, e)` touch a file piece or a shared object's mapping?
pub fn has_whole(r: SpaceRef, s: usize, e: usize) -> bool {
    r.lock().is_some_and(|sp| sp.recorded && sp.set.has_whole(s, e))
}
