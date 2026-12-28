// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! How references end: a release, the frames it gives back, an exit and an exec.

use super::*;

pub(super) trait ExitTable {
    #[track_caller]
    fn lock(&self) -> impl core::ops::DerefMut<Target = MemObjTable>;
    fn file_mapping(&self, _pages: usize) {}
    fn slot_count(&self) -> usize { self.lock().len() }
}

impl ExitTable for MemObjCell {
    fn lock(&self) -> impl core::ops::DerefMut<Target = MemObjTable> { MemObjCell::lock(self) }
}

/// Drop one reference `tid` holds, never one that is kept for a ring or a clone ([`MemHolder::kept`]).
/// `Stale` if `r` does not name the region; `Closed` if no reference was dropped.
/// A caller that holds none is refused, and so is one that still has a mapping:
/// either would free frames under live PTEs. Unmap first ([`memobj_take_mapping`]).
/// Frames go back only with the last reference.
pub fn memobj_release_ref(tid: u32, r: u32) -> Result<(), MemObjError> {
    let key = holder_key(tid).ok_or(MemObjError::Closed)?;
    let mut freed = Reclaim::new();
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let dropped = release_locked(&mut regions[i], key, &mut freed);
    drop(regions);
    freed.free();
    dropped.then_some(()).ok_or(MemObjError::Closed)
}

/// Release body. Caller holds the lock. `false` if nothing was dropped, else the frames to free after the lock are in `freed`,
/// which was new. Not returned by value: a [`Reclaim`] holds a run, and this is under the fault that ends an object.
pub(super) fn release_locked(region: &mut MemObj, key: u32, freed: &mut Reclaim) -> bool {
    // Refuse while this holder still has PTEs into the region.
    let Some(found) = region.holders.iter().position(|h| h.has_own() && h.key == key && !h.reaches_frames()) else {
        return false;
    };
    drop_refs_into(region, found, 1, freed);
    true
}

/// Give back one reference of `key` that was kept for a ring or a clone. `None`: its row ended with the Domain, and the reference with it.
/// Nothing is mapped by a kept reference, so one that is the row's last leaves no PTE behind.
///
/// Mutant `memobj-kept-of-another-row`: a reference of the row `key` has now goes.
pub(super) fn drop_kept_locked(region: &mut MemObj, key: u32) -> Option<Reclaim> {
    let hi = holder_index(region, key).filter(|&hi| region.holders[hi].kept != 0)?;
    region.holders[hi].kept -= 1;
    Some(drop_refs_locked(region, hi, 1))
}

/// A row of the ending Domain `key` on object `id` goes with every reference in it, kept or not. `false`: it has none that maps nothing.
fn end_row(id: usize, key: u32, holds: &impl ExitTable) -> bool {
    let mut regions = holds.lock();
    let region = &mut regions[id];
    let row = region.holders.iter().position(|h| h.refs > 0 && h.key == key && !h.reaches_frames());
    let freed = row.map(|hi| {
        let all = region.holders[hi].refs;
        drop_refs_locked(region, hi, all)
    });
    drop(regions);
    freed.map(|r| r.free_with(holds)).is_some()
}

/// Return every reference `tid` holds, except one a failed map pinned and those kept for its registered buffers and its clones.
/// `Stale` if `r` does not name the region; `Closed` if nothing was returned
/// (no reference, a mapping still recorded, or only those).
/// One `Cap<Shm>` names every reference on the holder, and the typed release
/// revokes it, so leaving any would pin the slot until exit. Other holders stay.
pub fn memobj_release_holder_ref(tid: u32, r: u32) -> Result<(), MemObjError> {
    let key = holder_key(tid).ok_or(MemObjError::Closed)?;
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let freed = release_holder_locked(&mut regions[i], key);
    drop(regions);
    freed.map(Reclaim::free).ok_or(MemObjError::Closed)
}

/// [`memobj_release_holder_ref`] body. Caller holds the lock. `None` if nothing returned.
fn release_holder_locked(region: &mut MemObj, key: u32) -> Option<Reclaim> {
    let idx = (0..MAX_MEMOBJ_HOLDERS).find(|&i| region.holders[i].refs > 0 && region.holders[i].key == key)?;
    let holder = region.holders[idx];
    // Still has PTEs: same refusal as `release_locked`.
    if holder.reaches_frames() {
        return None;
    }

    let n = holder.refs.saturating_sub(holder.stays());
    if n == 0 {
        return None;
    }
    Some(drop_refs_locked(region, idx, n))
}

/// Take `n` references off holder `idx` (`n` ≤ its `refs`). When none remain,
/// the slot is cleared and the frames are returned for the caller to free after the lock.
pub(super) fn drop_refs_locked(region: &mut MemObj, idx: usize, n: u32) -> Reclaim {
    let mut freed = Reclaim::new();
    drop_refs_into(region, idx, n, &mut freed);
    freed
}

/// [`drop_refs_locked`] into `freed`, which is new.
fn drop_refs_into(region: &mut MemObj, idx: usize, n: u32, freed: &mut Reclaim) {
    payer::leave_locked(region, idx, n);
    freed.end(region);
}

/// Frames taken out of objects, freed by [`Reclaim::free`] after the table lock.
/// The free is most of a release, so it stays out of the locked section. A frame
/// here is named by no object and no PTE. Either all of an object's, its page map whole, or at most [`RUN`] taken one by one;
/// a larger free (page-cache reclaim) goes in rounds.
#[must_use = "the frames go back to the allocator only through Reclaim::free, after the table lock"]
pub(super) struct Reclaim {
    /// A frame a clone shares keeps its mark; the last sharer frees it.
    pages: PageMap,
    n: usize,
    /// The Domain that owns the object the frames came from.
    owner: u32,
    /// The runs cut off a file's object.
    tail: Tail,
    /// The object whose pages are in the compressed pool, which ended: their
    /// entries go with it. 0: none.
    pub(super) forget: u32,
    /// A view's parent, whose kernel reference goes back after the lock. 0: none.
    pub(super) unpin: u32,
    /// The object whose payer ended while pages of it were in the compressed pool ([`payer::settle_stored`]). 0: none.
    stored: u32,
}

impl Reclaim {
    pub(super) const fn new() -> Self {
        Self { pages: PageMap::new(0), n: 0, owner: MEMOBJ_KERNEL_OWNER, tail: Tail::EMPTY, forget: 0, unpin: 0, stored: 0 }
    }

    pub(super) fn is_full(&self) -> bool {
        self.n == RUN
    }

    /// Take page `i`'s frame out of `region` (table lock held): the page slot
    /// is cleared, the frame is this value's. A page with no frame is skipped.
    pub(super) fn take(&mut self, region: &mut MemObj, i: usize) {
        assert!(!self.is_full(), "memobj: reclaim batch overrun");
        let Some(p) = region.pages.take_frame(i) else {
            return;
        };
        self.owner = region.owner_key;
        self.pages.set_frame(self.n, p);
        self.pages.put(Mark::Cow, self.n, region.pages.has(Mark::Cow, i));
        self.pages.set_payer(self.n, region.pages.payer(i));
        region.pages.set_payer(i, cache_share::NONE);
        self.n += 1;
        region.pages.put(Mark::Cow, i, false);
    }

    /// End `region` when nobody holds it: its slot is free, and what it held is this value's.
    /// No holder has a mapping recorded (a release refuses one that does), so freeing the frames is safe. Clearing the
    /// generation makes every capability that names the region stale, whichever table holds it. A frame a clone still
    /// shares (`cow_shared`) goes back only when the last sharer lets go of it.
    fn end(&mut self, region: &mut MemObj) {
        if total_refs(region) != 0 {
            return;
        }
        payer::end_locked(region);
        if out_or_moving(region) != 0 {
            self.forget = region.ident;
        }
        if region.view_of == 0 {
            self.take_all(region);
        }
        self.unpin = region.view_of;
        disown(region.ident);
        *region = MemObj::EMPTY;
    }

    /// Take every frame of `region`, and its page map with them. Swapped in place: two maps by value are two runs on the stack
    /// of the fault that ends an object.
    pub(super) fn take_all(&mut self, region: &mut MemObj) {
        assert!(self.n == 0, "memobj: a whole object joins a batch");
        self.owner = region.owner_key;
        core::mem::swap(&mut self.pages, &mut region.pages);
        region.pages.clear_for(region.page_count);
        self.n = RUN;
    }

    /// Take the runs past the one of page `from` of a file's object into `tail`, which has room.
    pub(super) fn take_tail(&mut self, region: &mut MemObj, from: usize, mut tail: Tail) {
        self.owner = region.owner_key;
        region.pages.cut(from, &mut tail);
        self.tail = tail;
    }

    /// Give every frame back to the allocator, unless a clone still shares
    /// it. With the table lock dropped.
    pub(super) fn free(self) {
        self.free_with(&MEMOBJS);
    }

    pub(super) fn free_with(self, table: &impl ExitTable) {
        if self.stored != 0 {
            payer::settle_stored(self.stored);
        }
        if self.forget != 0 && !cfg!(feature = "swap-forget-skipped-canary") {
            crate::pager::forget_object(pool_container(self.forget));
        }
        let books = match self.owner {
            0 | MEMOBJ_KERNEL_OWNER => crate::pmm::Books::Kernel,
            key => crate::pmm::Books::Domain(key),
        };
        let mut free = |g: page_map::Gone| {
            cache_share::sub(g.payer);
            if g.payer != cache_share::NONE {
                let _ = crate::pmm::set_frame_modifier(g.pa, crate::frame::F_FILE, false);
            }
            if !g.shared || crate::cow::page_decref(g.pa) {
                crate::pmm::free_page_of(crate::addr::PhysAddr::new(g.pa), books);
            }
        };
        self.pages.each_frame(&mut free);
        self.tail.each_frame(&mut free);
        if self.unpin != 0 {
            word::unpin_with(self.unpin, table);
        }
    }
}

/// Exit of `tid`, while its address space is still whole.
/// If this exit ends the space, every mapping record in it is forgotten
/// ([`forget_space`]): a record naming the freed root would be walked by a later revoke.
/// References go with the Domain's last member; a record they still carry names
/// another member's live space and is unmapped first.
pub fn memobj_release_all(tid: u32) {
    release_all(tid, &MEMOBJS);
}

pub(super) fn release_all(tid: u32, holds: &impl ExitTable) {
    let Some(key) = holder_key(tid) else { return };
    let root = host().space_root(tid);
    // Canary `memobj-space-kept-at-exit-canary`: a shared Domain's member
    // leaves its records naming the space it is about to free.
    if root != 0 && host().exit_ends_space(tid) && !cfg!(feature = "memobj-space-kept-at-exit-canary") {
        forget_space(key, root, holds);
    }
    // A Domain's references go with its last member, never with a thread's
    // exit. Canary `memobj-release-at-thread-exit-canary`: every exit gives
    // them back.
    if host().domain_shared(tid) && !cfg!(feature = "memobj-release-at-thread-exit-canary") {
        return;
    }
    // Pipe ends go first: peers must see EOF the moment the Domain is gone.
    pipe_drop_all(key, holds);
    // One created after the look is not this task's.
    for id in (0..holds.slot_count()).filter(|&id| taken(id)) {
        loop {
            // The record goes first, or release refuses a holder that still maps.
            drop_last_mapping(id, key, root, holds);
            if !end_row(id, key, holds) {
                break;
            }
        }
        // Others still hold it, and this Domain may be the one that pays.
        let mut freed = Reclaim::new();
        let mut regions = holds.lock();
        let region = &mut regions[id];
        if region.active {
            if payer::end_payer_locked(region, key) {
                freed.stored = region.ident;
            }
            freed.end(region);
        }
        drop(regions);
        freed.free_with(holds);
    }
}

/// Forget `key`'s mapping records in the space at `root`, one in each hold of the table. A mapping still recorded between two holds is whole:
/// a fault, a revoke or a drop finds it, and its leaves go with it later. No record joins: nobody else runs in this space.
fn forget_space(key: u32, root: usize, holds: &impl ExitTable) {
    for id in (0..holds.slot_count()).filter(|&id| taken(id)) {
        while forget_mapping(id, key, root, holds) {}
    }
}

/// Forget one mapping record of `key` on object `id` in the space at `root`. `false`: it has none. A file's leaves go with their record:
/// from then on the cache may drop the page, and a CPU in the exit still walks this root. The other leaves are the teardown's (`pager::forget`):
/// until then nothing reaches a frame through them.
fn forget_mapping(id: usize, key: u32, root: usize, holds: &impl ExitTable) -> bool {
    let any_space = cfg!(feature = "memobj-mapping-by-domain-canary");
    let theirs = |h: &MemHolder| h.refs > 0 && h.key == key && h.map_va != 0 && (any_space || h.root() == root);
    let mut regions = holds.lock();
    let region = &mut regions[id];
    let Some(hi) = region.holders.iter().position(theirs).filter(|_| region.active) else { return false };
    let e = take_ended_locked(region, hi);
    if region.paged.is_some() {
        holds.file_mapping(e.pages);
        let written = unmap_range_written(e.root, e.va, e.pages);
        if !cfg!(feature = "file-forget-space-no-dirty-canary") {
            mark_ended_locked(region, &e, written);
        }
        // A file's row is one mapping, so its reference ends with it. The cache holds one of its own: nothing is freed here.
        if !region.holders[hi].pinned {
            region.holders[hi] = MemHolder::empty();
        }
    }
    let_go(regions);
    true
}

/// Last member's release of object `id`: unmap a record that names a space other
/// than `own` (another member's, still live), then drop it. `own` 0 forgets the record.
///
/// Canary `memobj-last-release-no-unmap-canary`: every record is forgotten
/// without an unmap, and another member's leaves outlive the frames.
fn drop_last_mapping(id: usize, key: u32, own: usize, holds: &impl ExitTable) {
    let mut regions = holds.lock();
    let region = &mut regions[id];
    if !region.active {
        return;
    }
    let Some(hi) = region.holders.iter().position(|h| h.refs > 0 && h.key == key) else { return };
    region.holders[hi].building = false;
    if region.holders[hi].map_va == 0 {
        return;
    }
    let e = take_ended_locked(region, hi);
    if region.paged.is_some() {
        holds.file_mapping(e.pages);
    }
    let unmapped = own != 0 && e.root != own && !cfg!(feature = "memobj-last-release-no-unmap-canary");
    // Another member's leaves are read as they go. The owner's own space is ending, and its leaves are not read.
    let written = if unmapped { unmap_range_written(e.root, e.va, e.pages) } else { u64::MAX };
    mark_ended_locked(region, &e, written);
}

/// `tid` exec'd: forget every mapping record its Domain has in the space rooted
/// at `old_root` ([`forget_space`]; the task is leaving that root). References stay, but for a file mapping's, which nothing names any more.
/// A record in another space is not this exec's. Must run before the old root is freed.
///
/// Canary `swap-exec-stale-canary`: the records stay, naming a root that is gone.
pub fn memobj_exec(tid: u32, old_root: usize) {
    if cfg!(feature = "swap-exec-stale-canary") || old_root == 0 {
        return;
    }
    let Some(key) = holder_key(tid) else { return };
    forget_space(key, old_root, &MEMOBJS);
}
