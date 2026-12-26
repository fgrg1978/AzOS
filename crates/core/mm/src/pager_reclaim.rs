// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::*;

/// Not COW, not a contiguous-run member (a run is split first, `unmap_anon`), not executable. Module text would come back writable.
#[inline]
fn victim_leaf(w: u64) -> bool {
    let p = ARCH.pte_perms(w);
    ARCH.pte_is_valid(w) && ARCH.pte_is_leaf(w, 0) && p.user && !p.exec && !ARCH.pte_is_cow(w) && !ARCH.pte_is_contig(w)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Victim {
    /// A page of a private anonymous mapping.
    Anon {
        /// The space's page-table root.
        space: usize,
        va: usize,
    },
    /// A page of a shared object that opted in (`ATTR_SWAPPABLE`): the object's packed reference and the page's number in it.
    Obj { ident: u32, idx: usize },
}

/// `age_slots` feeds it. [`AnonReclaim`] reads victim order from it.
pub type Ages = aging::AgeTable;

/// The page is out of the table. The slot holds the `InTransit` marker `ticket` names.
#[derive(Clone, Copy)]
pub(super) struct Flight {
    pub(super) space: SpaceRef,
    pub(super) va: usize,
    pub(super) frame: PhysAddr,
    /// The leaf word that mapped the page, for a store that does not happen.
    pub(super) original: u64,
    pub(super) ticket: u32,
    pub(super) state: FlightState,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum FlightState {
    /// Not stored yet (or refused): the slot holds the marker.
    Out,
    /// The pool holds it and the slot says so.
    Published,
    /// The range was unmapped meanwhile: the slot is not ours any more, the pool's copy is dropped, the frame is what is left.
    Gone,
}

/// Oldest first. Never a file page, a COW share, a superpage, a space a fork is walking, or a pinned object.
pub struct DomainReclaim<'a> {
    spaces: &'a [Option<SpaceRef>],
    /// The Domain's key, which the shared objects charged to it name.
    key: u32,
    owner: usize,
    ages: &'a mut Ages,
    cursor: aging::Cursor,
    flight: Option<Flight>,
    held: Option<ObjFlight>,
    /// The last objects a pinned mapper kept this storm from, so each is recorded once ([`Rule::ReclaimSkip`]).
    skipped: [u32; SKIPPED_MEMORY],
    skipped_at: usize,
    /// Who paid for the last page stored stopped during the store: its object left the Domain, or its space ended.
    settled: bool,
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
    /// `spaces` are the Domain's address spaces (`None` skipped). Shared objects charged to `key` use pool slot `owner`. `ages` is what [`age_slots`] and [`age_objects`] fed.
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
            settled: false,
        }
    }

    /// The space of the source whose root is `root`.
    fn space_of(&self, root: usize) -> Option<SpaceRef> {
        self.spaces.iter().flatten().copied().find(|r| r.root() == root)
    }

    /// End the flight: the space counts one store fewer, the waiters are woken.
    pub(super) fn finish(f: Flight) {
        if let Some(mut sp) = f.space.lock().filter(|sp| sp.recorded) {
            sp.reclaiming = sp.reclaiming.saturating_sub(1);
        }
        RECLAIMING.fetch_sub(1, Ordering::AcqRel);
        store_ended();
    }

    /// Under the space's lock. `None` when no anonymous mapping holds the page any more.
    pub(super) fn slot_of<'t>(sp: &'t Space, f: &Flight) -> Option<&'t AtomicU64> {
        anon_slot(sp, f.va)
    }

    /// Under the space's lock. `None` when the space has no records or no table there.
    pub(super) fn leaf_of<'t>(sp: &'t Space, f: &Flight) -> Option<&'t AtomicU64> {
        if !sp.recorded {
            return None;
        }
        let p = vmm::walk(f.space.root(), f.va, false).ok()?;
        Some(vmm::pt_slot(p))
    }
}

/// `None` outside every anonymous mapping, or while the page has no slot storage. The space's lock is held.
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

    fn settled(&self) -> bool {
        self.settled
    }

    fn store(&mut self, v: Victim) -> Result<u32, zpool::Error> {
        self.settled = false;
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

    /// One record per object. Canaries `swap-skip-unrecorded-canary`: no record; `swap-skip-every-page-canary`: one per page offered.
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
        let published = memobj::memobj_swap_publish(f.ident, f.idx, self.key);
        if published != memobj::Published::Gone {
            self.settled = published == memobj::Published::OutUnpaid;
            if self.settled {
                disown_object(container);
            }
            f.state = FlightState::Published;
            // A fault that found the page in transit sleeps until a store ends.
            store_ended();
            return Ok(bytes as u32);
        }
        // The object ended while the page was being stored: nobody can ask for this copy.
        if !cfg!(feature = "swap-gone-entry-kept-canary") {
            with_pool(|p| p.remove_if(container, f.idx as u64, gen));
        }
        f.state = FlightState::Gone;
        Err(zpool::Error::Incompressible)
    }

    fn free_obj(&mut self) {
        if let Some(f) = self.held.take() {
            self.ages.evicted(memobj::pool_container(f.ident) as usize, f.idx);
            pmm::free_page(f.frame);
        }
    }

    fn keep_obj(&mut self) {
        let Some(f) = self.held.take() else { return };
        // The frame is the object's again unless the object ended meanwhile; no leaf is written, the next access faults and installs it.
        let back = f.state == FlightState::Out && memobj::memobj_swap_put_back(f.ident, f.idx, f.frame.as_usize());
        if !back {
            pmm::free_page(f.frame);
        }
        store_ended();
    }

    fn unmap_anon(&mut self, root: usize, va: usize) -> bool {
        debug_assert!(self.flight.is_none());
        let Some(space) = self.space_of(root) else { return false };
        // A page that leaves must not rejoin its reservation's run. Outside the space's lock: the reservations' lock is never taken under it.
        break_range(root, va, va + PAGE_SIZE);
        // Canary `reclaim-split-early-canary`: the split comes before the lock, and so before the checks that refuse a dead or paused space.
        if cfg!(feature = "reclaim-split-early-canary") {
            if let Some((first, pages)) = vmm::split_contig_deferred(root, va) {
                crate::vmm::user_shootdown(root, first, pages * PAGE_SIZE);
            }
        }
        let ticket = TICKET.fetch_add(1, Ordering::Relaxed);
        RECLAIMING.fetch_add(1, Ordering::AcqRel);
        let mut split = None;
        // Asked under the space's lock: a page taken before a task pinned the Domain is out when the pinning task looks here.
        let taken = space
            .lock()
            .filter(|_| !memobj::memobj_key_pins(self.key))
            .and_then(|mut sp| Self::take_out_locked(&mut sp, root, va, ticket, &mut split));
        // The run the take split is shot down whether the take went through or not; it covers the victim, so one shootdown serves both. Until it returns a hart can still write the frame through a cached translation.
        let (from, len) = split.map_or((va, PAGE_SIZE), |(first, pages)| (first, pages * PAGE_SIZE));
        let Some((frame, original)) = taken else {
            if split.is_some() && !cfg!(feature = "reclaim-refused-split-unshot-canary") {
                crate::vmm::user_shootdown(root, from, len);
            }
            RECLAIMING.fetch_sub(1, Ordering::AcqRel);
            return false;
        };
        crate::vmm::user_shootdown(root, from, len);
        self.flight = Some(Flight { space, va, frame, original, ticket, state: FlightState::Out });
        true
    }

    fn store_anon(&mut self) -> Result<u32, zpool::Error> {
        let Some(f) = self.flight.as_mut() else { return Err(zpool::Error::Incompressible) };
        let (bytes, gen) = match zpool_store(self.owner, f.space.key(), f.va, f.frame) {
            Ok(stored) => stored,
            Err(e) => {
                // The coder gave up on the bytes: not offered again until the page is touched (a storm would unmap and shoot it down for the same answer).
                if e == zpool::Error::Incompressible {
                    self.ages.mark_incompressible(f.space.root(), f.va / PAGE_SIZE);
                }
                return Err(e);
            }
        };
        let mut paid = true;
        let published = f.space.lock().is_some_and(|mut sp| match Self::slot_of(&sp, f) {
            // `release_range` drops the mapping before the pool's pages, so a publish that finds the mapping is followed by the slot's clear.
            Some(slot) if zpool::publish(&SlotWords, slot, f.ticket, PageMarker::Compressed, gen) => {
                sp.committed = sp.committed.saturating_sub(1);
                paid = f.space.bill().sub(1);
                true
            }
            _ => false,
        });
        if published {
            f.state = FlightState::Published;
            self.settled = !paid;
            return Ok(bytes as u32);
        }
        // The range was unmapped (or the space ended) while the page was being stored: nobody can ask for this copy.
        let (obj, pg) = zkey(f.space.key(), f.va);
        with_pool(|p| p.remove_if(obj, pg, gen));
        f.state = FlightState::Gone;
        // Not stored, not a refusal of the pool: the storm goes on, and `keep` frees the frame. (`Incompressible` is the one answer that does not end a storm.)
        Err(zpool::Error::Incompressible)
    }

    fn free_anon(&mut self) {
        if let Some(f) = self.flight.take() {
            self.ages.evicted(f.space.root(), f.va / PAGE_SIZE);
            pmm::free_page(f.frame);
            Self::finish(f);
        }
    }

    fn keep_anon(&mut self) {
        let Some(f) = self.flight.take() else { return };
        // Slot then leaf, both under the lock: a fault that sees `InTransit` waits, and a slot that is no longer this store's gets no leaf.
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
            // The page is gone (unmapped meanwhile): the frame was never anyone else's.
            pmm::free_page(f.frame);
        }
        Self::finish(f);
    }

    /// Under the space's lock: check the page again, turn its slot into the `InTransit` marker and clear its leaf. The frame and the leaf word it held. A page of a run splits the run first, once the checks of the space have passed (the members of a run age together, so a cold page is a cold run); `split` is the range left to shoot down.
    pub(super) fn take_out_locked(sp: &mut Space, root: usize, va: usize, ticket: u32, split: &mut Option<(usize, usize)>) -> Option<(PhysAddr, u64)> {
        if !sp.recorded {
            return None;
        }
        // A fork walks the space: the pages it passes must stay.
        if sp.forking != 0 || vmm::write_would_enter_kernel_table(root, va) {
            return None;
        }
        // A leaf of 4 KiB: a promoted block's level-1 word is no page of ours (promotion runs under this lock, so the answer holds).
        if vmm::leaf_level(root, va) != Some(0) {
            return None;
        }
        let slot = anon_slot(sp, va)?;
        if !cfg!(any(feature = "reclaim-run-kept-canary", feature = "reclaim-split-early-canary")) {
            if let Some(range) = vmm::split_contig_deferred(root, va) {
                let _ = split.replace(range);
            }
        }
        let p = vmm::walk(root, va, false).ok()?;
        let leaf = vmm::pt_slot(p);
        let w = leaf.load(Ordering::Acquire);
        let frame = ARCH.pte_phys(w);
        // Shared, untracked, or not the frame the slot names: not ours to free.
        if !victim_leaf(w)
            || slot::frame_of(slot.load(Ordering::Acquire)) != Some(frame)
            || pmm::desc_of(frame).is_none()
            || crate::cow_table::page_is_shared(frame)
        {
            return None;
        }
        zpool::take_out(&SlotWords, slot, ticket).ok()?;
        // The leaf may have changed since the read (the hardware's Accessed or Dirty bit): the page stays.
        if crate::pt::pt_cas(leaf, w, ARCH.pte_empty()).is_err() {
            slot.store(slot::frame(frame), Ordering::Release);
            return None;
        }
        sp.reclaiming += 1;
        Some((PhysAddr::new(frame), w))
    }
}

/// Residency comes from the slot, not the leaf. The Accessed bit is cleared under the space lock, so a freed table is not written after reissue. `false`: a chunk did not fit.
pub fn age_slots(r: SpaceRef, owner: usize, ages: &mut Ages) -> bool {
    if aging::CEILING == 0 {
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

/// The object's holders are its reverse map. `false`: a chunk did not fit.
pub fn age_objects(key: u32, owner: usize, ages: &mut Ages) -> bool {
    if aging::CEILING == 0 {
        return true;
    }
    let harvest = |root: usize, va: usize, pages: usize| ARCH.harvest_accessed(root, va, pages);
    let mut fit = true;
    let mut from = 0;
    while let Some(o) = memobj::memobj_age_next(key, from, &harvest) {
        from = o.next;
        fit &= ages.observe(owner, memobj::pool_container(o.ident) as usize, o.run as u32, bits(0, o.pages), o.resident, o.accessed);
    }
    fit
}

/// Both bit sets are read with the space's lock held. `None`: the space ended.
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
        // Canary `age-slots-ignored-canary`: every page of the window counts as resident, whatever its slot says.
        if frame.is_some_and(|f| pmm::desc_of(f).is_some() && !crate::cow_table::page_is_shared(f))
            || cfg!(feature = "age-slots-ignored-canary")
        {
            resident |= 1 << i;
        }
    }
    if resident == 0 || vmm::leaf_level(r.root(), base + resident.trailing_zeros() as usize * PAGE_SIZE) != Some(0) {
        return Some((0, 0));
    }
    // Only the span that holds them: the Accessed bit of a page another mapping owns is not ours to clear.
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


fn bits(first: usize, last: usize) -> u64 {
    let upto = if last >= 64 { u64::MAX } else { (1u64 << last) - 1 };
    upto & !((1u64 << first) - 1)
}

/// One per task slot, up to 64. A full table means the fault takes a plain page. None when reservations are off.
const RESV_SLOTS: usize = if !resv::ENABLED {
    0
} else if (azos_limits::MAX_TASKS as usize) < 8 {
    8
} else if (azos_limits::MAX_TASKS as usize) > 64 {
    64
} else {
    azos_limits::MAX_TASKS as usize
};

/// Lookups and bit flips only. Never held across the page allocator, a zero, or a space's lock.
static RESVS: SpinLock<ResvTable<RESV_SLOTS>> = SpinLock::new(ResvTable::new());

/// A reservation bets its whole block gets used, so it is not placed while memory is tight.
const RESV_MIN_FREE_BLOCKS: usize = 4;

/// A reservation of `root`'s holds the 2 MiB block at `block`.
pub(super) fn block_reserved(root: usize, block: usize) -> bool {
    resv::ENABLED && RESVS.lock_irqsave().find(root, block).is_some()
}

/// Give the frames of a broken reservation that no thread holds back to the allocator.
fn release_unused(r: resv::Resv) {
    for pa in r.unused() {
        pmm::free_page(PhysAddr::new(pa));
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

/// Promoted blocks stay whole: the clone shares them (`pager_ops::clone_block`). `false`: a block could not be split. Call [`fork_end`] either way.
/// Canary `fork-demotes-canary`: every block of the parent is split first. The wait sleeps outside this module's locks.
pub fn fork_begin(r: SpaceRef) -> bool {
    if !reclaim_hold(r) {
        return true;
    }
    if !resv::ENABLED {
        return true;
    }
    // A promotion that passed its checks before the flag went up finished under the space's lock, which the block above took after it.
    break_root(r.root());
    !cfg!(feature = "fork-demotes-canary") || vmm::demote_all_user_megas(r.root())
}

/// The child's pages are copy-on-write, so no table of them is promoted until they are filled again.
pub fn fork_end(r: SpaceRef) {
    reclaim_release(r);
}

/// A page taken out stays out until the child's mappings are cloned.
pub struct ForkHold(Option<SpaceRef>);

#[cfg(any(test, feature = "ktest", feature = "personality-linux", feature = "personality-foreign"))]
impl ForkHold {
    /// A hold on `r`, whose [`fork_begin`] succeeded (none: a root no space has).
    pub(crate) fn new(r: Option<SpaceRef>) -> Self {
        // Canary `fork-hold-canary`: the hold ends with the walk, so a sibling's restore or store runs while the markers are copied.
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

/// Counted, so holds nest. A space with no records is held too: its image pages are copy-on-write. `false`: the space is gone. Sleeps while a store is in flight, so call it outside this module's locks.
fn reclaim_hold(r: SpaceRef) -> bool {
    loop {
        let seen = MARKER_SEQ.load(Ordering::Acquire);
        {
            let Some(mut sp) = r.lock() else { return false };
            // Without records nothing of it is in flight, whatever the last ones left in the count.
            if sp.reclaiming == 0 || !sp.recorded {
                sp.forking += 1;
                return true;
            }
        }
        MARKER_WAIT.wait_if_for(azos_sync::waitstat::Site::PagerStore, || MARKER_SEQ.load(Ordering::Acquire) == seen);
    }
}

fn reclaim_release(r: SpaceRef) {
    if let Some(mut sp) = r.lock() {
        sp.forking = sp.forking.saturating_sub(1);
    }
    // The restores that waited for the hold to end.
    store_ended();
}

/// Nothing is in flight when this is made, and nothing new leaves while it lives.
pub struct ReclaimPause(SpaceRef);

impl Drop for ReclaimPause {
    fn drop(&mut self) {
        reclaim_release(self.0);
    }
}

/// A leaf swapped for `InTransit` between the read and the store would be overwritten on a frame the store then frees.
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

/// `false` when there is none. An allocator that ran dry.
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
                pmm::free_page(f);
            }
            Source::Held(_) => {}
            Source::Run { run, idx, frame } => {
                // The reservation takes it back; if it is gone, the frame is this thread's to free.
                if !RESVS.lock_irqsave().unclaim(root, block, run, idx) {
                    pmm::free_page(frame);
                }
            }
        }
    }
}

/// Make a reservation for the block at `block` of `root`, if the block is untouched and memory allows. `true` when the table holds one afterwards (also when another thread made it first).
fn make_reservation(root: usize, block: usize) -> bool {
    if pmm::free_pages_hint() < RESV_MIN_FREE_BLOCKS * resv::BLOCK_PAGES || !vmm::user_block_untouched(root, block) {
        return false;
    }
    // No frame of the run reaches a reader before `claim` hands it out and the fault path zeroes it (`resolve_fault`).
    let Ok(run) = NewFrames::run(resv::BLOCK_PAGES, resv::BLOCK_SIZE) else {
        return false;
    };
    let kept = RESVS.lock_irqsave().insert(root, block, run.phys()).is_ok();
    if kept {
        let _ = run.hand_over();
    } else {
        // Full, or another thread's was in first: ours goes back whole.
        drop(run);
        return RESVS.lock_irqsave().find(root, block).is_some();
    }
    true
}

/// The frame for the fault at `page` from the block's reservation, making the reservation first when the block qualifies. `None`: take a plain page.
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
            // Another thread holds this frame and may be preempted before it installs. Waiting would spin on one hart. A plain page races it; the loser gives its frame back and the block is not promoted.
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

/// A page of a reservation is installed: when it was the last, swap the block's table for one leaf.
pub(super) fn after_install(r: SpaceRef, block: usize, run: usize, idx: usize, write: bool) {
    let root = r.root();
    let filled = RESVS.lock_irqsave().installed(root, block, run, idx);
    if !matches!(filled, Filled::Complete(_)) {
        return;
    }
    // Under the space's lock the mapping is still one record, so no `munmap` or `mprotect` can cut the block before the swap. Slots keep naming the frames.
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

/// Folds into the neighbouring anonymous object of the same permission, or makes a new one. Commits nothing. `Full`: the caller commits eagerly.
pub fn reserve(r: SpaceRef, start: usize, end: usize, write: bool) -> Result<(), MapError> {
    if start >= end {
        return Err(MapError::Invalid);
    }
    unsealed(r, start, end)?;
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
    let fresh = anon_obj::create(lo, hi - lo).ok_or(MapError::Full)?;
    let res = match r.lock() {
        Some(mut sp) => {
            sp.open();
            let res = sp.set.insert(Mapping::anon(start, end, write, fresh.id(), lo));
            if res.is_err() && sp.set.is_empty() {
                sp.close_unused();
            }
            res
        }
        None => Err(MapError::Full),
    };
    match res {
        Ok(()) => _ = fresh.hand_over(),
        Err(_) => fresh.destroy(r.root()),
    }
    res
}

/// Commits and charges nothing: a shared mapping is the cache's memory. One user of `obj` until it ends.
pub fn reserve_file(
    r: SpaceRef,
    start: usize,
    end: usize,
    write: bool,
    shared: bool,
    obj: u32,
    off: usize,
    lease: u32,
) -> Result<(), MapError> {
    unsealed(r, start, end)?;
    if !vmm::user_range_vacant(r.root(), start, end) {
        return Err(MapError::Overlap);
    }
    {
        let mut sp = r.lock().ok_or(MapError::Full)?;
        sp.open();
        let res = sp.set.insert(Mapping::file(start, end, write, shared, obj, off).leased(lease));
        if res.is_err() {
            if sp.set.is_empty() {
                sp.close_unused();
            }
            return res;
        }
    }
    memobj::memobj_paged_region_add_ref(obj);
    Ok(())
}

/// The caller placed the range and maps its frames. Charges nothing.
pub fn reserve_obj(r: SpaceRef, start: usize, end: usize, obj: u32) -> Result<(), MapError> {
    unsealed(r, start, end)?;
    let mut sp = r.lock().ok_or(MapError::Full)?;
    sp.open();
    let res = sp.set.insert(Mapping::obj(start, end, obj, 0));
    if res.is_err() && sp.set.is_empty() {
        sp.close_unused();
    }
    res
}

/// [`reserve_obj`] of a loan. Its page is taken now, so losing the object later cannot fail for want of one.
pub fn reserve_loan(r: SpaceRef, start: usize, end: usize, obj: u32) -> Result<(), MapError> {
    let scratch = Spare::page(r.root()).map_err(|_| MapError::Full)?;
    let res = match r.lock() {
        Some(mut sp) => {
            sp.open();
            let res = sp.set.insert(Mapping::loan(start, end, obj, scratch));
            if res.is_err() && sp.set.is_empty() {
                sp.close();
            }
            res
        }
        None => Err(MapError::Full),
    };
    if res.is_err() {
        anon_obj::free_page(r.root(), scratch);
    }
    res
}

/// The loan recorded at `s`, still held or not: its object and its end.
pub fn loan_at(r: SpaceRef, s: usize) -> Option<(u32, usize)> {
    let sp = r.lock().filter(|sp| sp.recorded)?;
    let m = *sp.set.find(s)?;
    match m.backing {
        Backing::Obj { obj, scratch: 1.. } if m.start == s => Some((obj, m.end)),
        _ => None,
    }
}

/// `inherit`: a fork gives the child the same range. A failed map releases the record. Never executable.
pub fn reserve_phys(
    r: SpaceRef,
    start: usize,
    end: usize,
    write: bool,
    pa: usize,
    mem: MemType,
    inherit: bool,
) -> Result<(), MapError> {
    unsealed(r, start, end)?;
    let mut sp = r.lock().ok_or(MapError::Full)?;
    sp.open();
    let res = sp.set.insert(Mapping::phys(start, end, write, pa, mem, inherit));
    if res.is_err() && sp.set.is_empty() {
        sp.close_unused();
    }
    res
}

/// One load. Set when a mapping was taken from its holder since the last [`reap_stale`].
#[inline]
pub fn stale_pending(r: SpaceRef) -> bool {
    r.stale_seen().load(Ordering::Relaxed) != memobj::memobj_stale_epoch()
}

/// A MOVE, a revoke, or a purge took the leaves and left the record. `dropped` is told each range. Under the group's layout lock.
/// A loan's record stays: its holder still uses the address, and ends it itself.
/// Canary `loan-record-reaped-canary`: it goes like the others.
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
            if let Backing::Obj { obj, scratch } = m.backing {
                if scratch != 0 && !cfg!(feature = "loan-record-reaped-canary") {
                    continue;
                }
                if !memobj::memobj_books_ref(obj, root, m.start) && release_range(r, m.start, m.end).is_ok() {
                    dropped(m.start, m.end);
                    gone += 1;
                }
            }
        }
        at += n - gone;
    }
}


pub fn covers(r: SpaceRef, s: usize, e: usize) -> bool {
    r.lock().is_some_and(|sp| sp.recorded && sp.set.covered_pages(s, e) != 0)
}


pub fn has_obj(r: SpaceRef, s: usize, e: usize) -> bool {
    r.lock().is_some_and(|sp| sp.recorded && sp.set.has_obj(s, e))
}


pub fn is_phys_range(r: SpaceRef, s: usize, e: usize, pa: usize) -> bool {
    r.lock().is_some_and(|sp| {
        sp.recorded
            && sp.set.find(s).is_some_and(|m| {
                m.start == s && m.end == e && matches!(m.backing, Backing::Phys { .. }) && m.off == pa >> azos_arch_api::PAGE_SHIFT
            })
    })
}


pub fn has_phys(r: SpaceRef, s: usize, e: usize) -> bool {
    r.lock().is_some_and(|sp| sp.recorded && sp.set.has_phys(s, e))
}

/// The space's sweeps free every user leaf they find, so these are cleared first, with the shootdown and without a free.
///
/// Canary `mm-rmap-missing-canary`: the leaves stay, and the sweep frees the object's frames under its other mappers.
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
    pub lease: u32,
}

impl FileRegion {
    /// What an array of them starts as.
    pub const NONE: FileRegion = FileRegion { start: 0, end: 0, obj: 0, off: 0, shared: false, lease: crate::mapping::NO_LEASE };
}

/// `Invalid` when the range would cut a file mapping. `Full` when `out` is too short. Nothing changes.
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
                out[n] = FileRegion { start: m.start, end: m.end, obj, off: m.off, shared, lease: m.lease };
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
