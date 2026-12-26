// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Frames that leave an object under pressure and come back: the purge, the storm's take, the restore.

use super::*;

// The purge writes nothing: the owner rebuilds what it dropped. Beside it, a
// clean cache page is re-read and a compressed page is restored on a fault.

/// One `Rule::Purge` for `pages` dropped, Domain `key` (0: the machine).
/// No lock held: a record may flush to the medium. Nothing for no pages.
pub(super) fn record_purge(key: u32, what: azos_decision::numbers::Purged, pages: usize) {
    if pages != 0 {
        let bytes = (pages * azos_arch::PAGE_SIZE) as u64;
        azos_decision::numbers::record_purge(key, what, bytes, azos_decision::numbers::PurgeWhy::Done);
    }
}

/// Mark volatile object `r` droppable (`volatile`) or in use (`!volatile`).
/// `true`: already purged, contents gone, state unchanged. `BadArg` without
/// [`ATTR_VOLATILE`]. `Cap(MissingPerms)` unless `tid` owns it: a share must
/// not make it droppable under the others.
pub fn memobj_set_volatile_ref(tid: u32, r: u32, volatile: bool) -> Result<bool, MemObjError> {
    let key = holder_key(tid).ok_or(MemObjError::Closed)?;
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let o = &mut regions[i];
    if o.attrs & ATTR_VOLATILE == 0 {
        return Err(MemObjError::BadArg);
    }
    if o.owner_key != key {
        return Err(MemObjError::Cap(CapError::MissingPerms));
    }
    if o.purge == PurgeState::Purged {
        return Ok(true);
    }
    o.purge = if volatile { PurgeState::Volatile } else { PurgeState::Held };
    Ok(false)
}

/// May reclaim take this object's frames now, if no clone shares them? `mem_locked` answers whether a
/// Domain key is on a `mem = "locked"` row.
fn purgeable(o: &MemObj, mem_locked: fn(u32) -> bool) -> bool {
    // Canaries: `memobj-purge-held-canary` takes an object in use too;
    // `memobj-purge-kernel-held-canary`: the kernel's own reference
    // (`memobj_frames_pin`: direct-map addresses of the frames; a guest's RAM)
    // does not stop the purge; `memobj-purge-locked-canary`: a `mem = "locked"`
    // Domain's object is taken like any other. Check the cheap fields before scanning tasks.
    o.active && o.attrs & ATTR_VOLATILE != 0
        && (o.purge == PurgeState::Volatile || (cfg!(feature = "memobj-purge-held-canary") && o.purge == PurgeState::Held))
        && !any_pinned(o)
        && (cfg!(feature = "memobj-purge-kernel-held-canary") || !o.holders.iter().any(|h| h.refs > 0 && h.key == MEMOBJ_KERNEL_OWNER))
        && (o.charge_key == 0 || cfg!(feature = "memobj-purge-locked-canary") || !mem_locked(o.charge_key))
}

/// Take the frames of volatile object `o`: unmap it from every holder, take the
/// frames out, give the charge back. Table lock held. The Domain that was
/// charged, the pages taken, and their frames to free after the lock.
fn purge_locked(o: &mut MemObj) -> (u32, usize, Reclaim) {
    let mut freed = Reclaim::new();
    for hi in 0..MAX_MEMOBJ_HOLDERS {
        let h = &mut o.holders[hi];
        if h.is_mapped() {
            let (root, va, pages) = (h.root(), h.map_va, h.map_pages);
            h.clear_mapping();
            // The PTEs go now, shot down on every hart, before a frame is
            // freed; the records are the holder's to drop, as after a MOVE.
            unmap_range(root, va, pages);
            note_stale();
        }
    }
    let pages = o.page_count;
    freed.take_all(o);
    // The frames are not the Domain's any more; zeroed so the last release does
    // not give them back a second time. The metadata's charge (`meta_key`)
    // stays until the object does.
    let key = o.charge_key;
    if key != 0 {
        host().discharge(key, pages as u32);
        o.charge_key = 0;
    }
    o.purge = PurgeState::Purged;
    (key, pages, freed)
}

/// Drop volatile objects until `max_pages` pages are free, or none is left.
/// Stage 0: nothing is written. `mem_locked` keeps a `mem = "locked"` Domain.
/// One `Rule::Purge` record per object, lock not held. An object goes whole, so
/// the answer may pass `max_pages` by less than one object.
pub fn memobj_purge_volatile(max_pages: usize, mem_locked: fn(u32) -> bool) -> usize {
    purge_charged(None, max_pages, mem_locked)
}

/// [`memobj_purge_volatile`] for the objects charged to Domain `key` alone: what a Domain over its own watermark drops first, before
/// any of its pages is compressed or written out.
///
/// Mutant `purge-of-any-domain`: another Domain's object goes too.
pub fn memobj_purge_volatile_of(key: u32, max_pages: usize, mem_locked: fn(u32) -> bool) -> usize {
    if key == 0 {
        return 0;
    }
    purge_charged(Some(key), max_pages, mem_locked)
}

fn purge_charged(of: Option<u32>, max_pages: usize, mem_locked: fn(u32) -> bool) -> usize {
    let (mut freed, mut from, mut settle) = (0, 0, Settle::new());
    while freed < max_pages {
        let mut regions = MEMOBJS.lock();
        let ours = |o: &MemObj| of.is_none_or(|k| o.charge_key == k);
        let Some(i) = (from..regions.len()).find(|&i| ours(&regions[i]) && purgeable(&regions[i], mem_locked)) else { break };
        from = i;
        if settle.more(&mut regions[i]) {
            let_go(regions);
            continue;
        }
        from = i + 1;
        if regions[i].pages.any(Mark::Cow) {
            continue;
        }
        let (key, pages, frames) = purge_locked(&mut regions[i]);
        drop(regions);
        frames.free();
        record_purge(key, azos_decision::numbers::Purged::AnonPages, pages);
        freed += pages;
    }
    freed
}

/// The name the compressed pool gives the object `ident`: an odd value, never
/// the key of an address space (those name aligned objects).
pub fn pool_container(ident: u32) -> u64 {
    (u64::from(ident) << 1) | 1
}

/// The object a pool container names, if it names one.
pub fn container_ident(container: u64) -> Option<u32> {
    (container & 1 == 1).then_some((container >> 1) as u32)
}

/// Charged to `key`, Anon, opted in, shared with no clone, and no holder pins its memory. The stable
/// half of eligibility, asked once the marks are settled ([`Settle`]); [`swap_ready`] is the half that changes.
///
/// Canary `swappable-ignored-canary`: the attribute is not read, so a plain
/// object is taken like an opted-in one. Canary `object-mapper-pin-canary`:
/// only the object's owner is asked whether its memory is pinned, not each
/// mapper.
pub(super) fn swap_candidate(o: &MemObj, key: u32) -> bool {
    swap_eligible(o, key) && !o.pages.any(Mark::Cow) && pinning_holder(o).is_none()
}

/// The object is the storm's by owner, kind and opt-in, whoever maps it.
fn swap_eligible(o: &MemObj, key: u32) -> bool {
    let opted = o.attrs & ATTR_SWAPPABLE != 0 || cfg!(feature = "swappable-ignored-canary");
    o.active && key != 0 && o.charge_key == key && o.kind == MemKind::Anon && opted
        && o.attrs & ATTR_VOLATILE == 0
        && (o.attrs & ATTR_NO_KERNEL_MAP == 0 || cfg!(feature = "swap-opaque-canary"))
}

/// A holder that keeps the object's memory in place: the kernel
/// ([`MEMOBJ_KERNEL_OWNER`]), or a Domain with a task that pins its memory
/// ([`Host::pins_memory`]), whose TID is answered.
///
/// Canary `object-mapper-pin-canary`: only the object's owner is asked whether
/// its memory is pinned, not each holder. Canary `memobj-pin-not-asked-canary`:
/// no Domain is asked, so a real-time holder's object is taken.
fn pinning_holder(o: &MemObj) -> Option<u32> {
    o.holders.iter().filter(|h| h.refs > 0).find_map(|h| {
        if h.key == MEMOBJ_KERNEL_OWNER {
            return Some(h.key);
        }
        let asked = (!cfg!(feature = "object-mapper-pin-canary") || h.key == o.owner_key)
            && !cfg!(feature = "memobj-pin-not-asked-canary");
        if asked { host().pins_memory(h.key) } else { None }
    })
}

/// Is nothing in flight on the object that a reclaimer's unmap could miss?
///
/// Canary `swap-ready-ignored-canary`: an install in flight or a map being
/// built does not stop the take.
fn swap_ready(o: &MemObj, idx: usize) -> bool {
    cfg!(feature = "swap-ready-ignored-canary") || (o.pages.installs(idx) == 0 && !any_pinned(o))
}

/// What the aging pass learned about one run of pages of a swappable object.
#[derive(Clone, Copy, Debug)]
pub struct AgedObject {
    /// Where to resume the walk.
    pub next: usize,
    pub ident: u32,
    /// The run, and its pages.
    pub run: usize,
    pub pages: usize,
    /// Bit `i`: page `i` is resident and could be taken.
    pub resident: u64,
    /// Bit `i`: a mapping used page `i` since the last pass.
    pub accessed: u64,
}

/// The next run of pages of a swappable object of Domain `key` from `from` on (0, then [`AgedObject::next`]): resident
/// pages, and pages mappers used since the last pass. `harvest` runs under the
/// table lock. `None` when no object is left.
pub fn memobj_age_next(key: u32, from: usize, harvest: &dyn Fn(usize, usize, usize) -> u64) -> Option<AgedObject> {
    // A place in the walk: the slot, and the run in the object there.
    const RUNS: usize = MAX_MEMOBJ_PAGES.div_ceil(RUN);
    let (mut from, mut settle) = (from, Settle::new());
    let (regions, i, k) = loop {
        let mut regions = MEMOBJS.lock();
        let (i, k) = (from / RUNS..regions.len()).find_map(|i| {
            let k = if i == from / RUNS { from % RUNS } else { 0 };
            (k * RUN < regions[i].page_count && swap_eligible(&regions[i], key)).then_some((i, k))
        })?;
        from = i * RUNS + k;
        if settle.more(&mut regions[i]) {
            let_go(regions);
            continue;
        }
        if swap_candidate(&regions[i], key) {
            break (regions, i, k);
        }
        from = (i + 1) * RUNS;
    };
    let o = &regions[i];
    let resident = o.pages.bits(Mark::Resident, k) & !o.pages.bits(Mark::Transit, k);
    let mut accessed = 0u64;
    for h in &o.holders {
        if let Some((lo, n)) = h.in_run(o.page_count, k) {
            accessed |= harvest(h.root(), h.va_of(lo), n) << (lo - k * RUN);
        }
    }
    let pages = (o.page_count - k * RUN).min(RUN);
    Some(AgedObject { next: i * RUNS + k + 1, ident: o.ident, run: k, pages, resident, accessed: accessed & resident })
}

/// Is `container` an object charged to the Domain `key` that its storm may
/// ask for pages? For the age table's walk, which keeps Domains apart.
pub fn memobj_swap_owned(container: u64, key: u32) -> bool {
    let Some(r) = container_ident(container) else { return false };
    lock_settled(r, |o| swap_eligible(o, key)).is_ok_and(|(regions, i)| swap_candidate(&regions[i], key))
}

/// Take page `idx` of `ident` out of every mapping for Domain `key`'s storm.
/// The frame is the caller's and the page is in transit. Otherwise nothing
/// moves: not the storm's, something in flight ([`swap_ready`]), or not resident.
pub fn memobj_swap_take(ident: u32, idx: usize, key: u32) -> Take {
    let Ok((mut regions, i)) = lock_settled(ident, |o| swap_eligible(o, key)) else { return Take::Not };
    let o = &mut regions[i];
    if idx >= o.page_count || !swap_eligible(o, key) || o.pages.any(Mark::Cow) {
        return Take::Not;
    }
    if let Some(mapper) = pinning_holder(o) {
        // The kernel's own reference is a plain refusal; a process that pins
        // its memory is the storm's to say it left the object alone.
        return if mapper == MEMOBJ_KERNEL_OWNER { Take::Not } else { Take::Pinned { mapper, pages: o.page_count } };
    }
    if !swap_ready(o, idx) || o.frame(idx).is_none() || o.pages.has(Mark::Transit, idx) {
        return Take::Not;
    }
    // Leaves go in this hold, before the frame stops being the object's
    // (`transit` blocks a new install); the shootdown is after, so no call
    // waits behind the IPIs. Canary `swap-rmap-skip-canary`: the leaves stay.
    let _owed = Owed::begin();
    let mut shots: [Shot; MAX_MEMOBJ_HOLDERS] = [None; MAX_MEMOBJ_HOLDERS];
    if !cfg!(feature = "swap-rmap-skip-canary") && !clear_frame_in(o, idx, &mut shots) {
        // A leaf the clear may not touch: the frame stays. Leaves that did go are shot down.
        drop(regions);
        shoot_down(&shots);
        return Take::Not;
    }
    let Some(frame) = o.pages.take_frame(idx) else { return Take::Not };
    o.pages.put(Mark::Transit, idx, true);
    if cfg!(feature = "take-shootdown-under-table-canary") {
        shoot_down(&shots);
    }
    drop(regions);
    if !cfg!(feature = "take-shootdown-under-table-canary") {
        shoot_down(&shots);
    }
    Take::Frame(frame)
}

/// Host suites only: is the object table held right now? What a shootdown hook
/// asks to tell a take that shoots after its hold from one that shoots in it.
#[cfg(not(target_os = "none"))]
pub fn shim_table_held() -> bool {
    MEMOBJS.try_lock().is_none()
}

/// What [`memobj_swap_take`] found.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Take {
    /// The page is out of every mapping and the frame is the caller's.
    Frame(usize),
    /// A process that maps the object pins its memory: the object is left alone.
    Pinned { mapper: u32, pages: usize },
    /// Not the storm's, or not takable now.
    Not,
}

/// What [`memobj_swap_publish`] found.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Published {
    /// The page is out, and its charge is the storm's to give back.
    Out,
    /// The page is out. The Domain stopped paying for the object meanwhile, and its charge went then: the pool's copy is
    /// nobody's either.
    OutUnpaid,
    /// The object is gone or is not the one the store began on: the caller drops the pool's copy.
    Gone,
}

/// The store of page `idx`, for the storm of Domain `key`, succeeded: the pool holds the bytes, the page is out.
pub fn memobj_swap_publish(ident: u32, idx: usize, key: u32) -> Published {
    let mut regions = MEMOBJS.lock();
    let Ok(i) = live_index(&regions, ident) else { return Published::Gone };
    let o = &mut regions[i];
    if !o.pages.has(Mark::Transit, idx) || o.pages.has(Mark::Out, idx) {
        return Published::Gone;
    }
    o.pages.put(Mark::Transit, idx, false);
    o.pages.put(Mark::Out, idx, true);
    if o.charge_key == key { Published::Out } else { Published::OutUnpaid }
}

/// The store of page `idx` did not happen: `frame` is the object's again. No
/// leaf is written; the next access faults and installs it. `false` when the
/// object is gone: the frame is the caller's to free.
pub fn memobj_swap_put_back(ident: u32, idx: usize, frame: usize) -> bool {
    let mut regions = MEMOBJS.lock();
    let Ok(i) = live_index(&regions, ident) else { return false };
    let o = &mut regions[i];
    if !o.pages.has(Mark::Transit, idx) || o.pages.has(Mark::Out, idx) || o.frame(idx).is_some() {
        return false;
    }
    // Canary `swap-put-back-lost-canary`: the frame is not given back to the
    // page, and the caller believes it was.
    if !cfg!(feature = "swap-put-back-lost-canary") {
        o.set_frame(idx, frame);
    }
    o.pages.put(Mark::Transit, idx, false);
    true
}

/// What a fault on a mapped page of a shared object finds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjLook {
    /// The page is resident: install this frame, writable as the mapping is.
    /// The object holds off every take until [`memobj_install_done_ref`].
    Frame { frame: usize, write: bool },
    /// A store or another fault's restore is moving the page: wait for it to
    /// end, look again.
    Wait,
    /// The page is out and this fault owns the way back:
    /// [`memobj_restore_install`] or [`memobj_restore_abort`] ends it.
    Restore,
    /// Not the pager's: the object is gone, the mapping does not reach the
    /// page, or the page has neither a frame nor a copy.
    Gone,
}

/// Decide a fault of the address space `root` at the page address `at`, page `idx` of the object `r` names, from the
/// object's state under its lock. The page is the object's only where the holder's mapping books it: a loan its lender
/// took back stays at its address, and the same object may be mapped again at another.
/// Canary `loan-lost-aliases-canary`: any address of the space reaches the new mapping's frames.
pub fn memobj_fault_look(r: u32, root: usize, idx: usize, at: usize) -> ObjLook {
    let mut regions = MEMOBJS.lock();
    let Ok(i) = live_index(&regions, r) else { return ObjLook::Gone };
    let o = &mut regions[i];
    let Some(write) = o.holders.iter().find(|h| h.is_mapped() && h.root() == root && h.maps_page(idx) && h.books_at(idx, at)).map(|h| h.map_write) else {
        // A mapping being booked (its leaves are made, its record is not yet) is
        // a retry for a sibling thread that touches it, not a bad address.
        // Canary `swap-building-gone-canary`: it is a bad address.
        let booking = o.holders.iter().any(MemHolder::leaves_in_flight) && !cfg!(feature = "swap-building-gone-canary");
        o.booking_waited |= booking;
        return if booking { ObjLook::Wait } else { ObjLook::Gone };
    };
    if idx >= o.page_count {
        return ObjLook::Gone;
    }
    // Canary `swap-transit-ignored-canary`: a page being stored is taken for a
    // page that has no copy.
    if o.pages.has(Mark::Transit, idx) && !cfg!(feature = "swap-transit-ignored-canary") {
        return ObjLook::Wait;
    }
    if o.pages.has(Mark::Out, idx) {
        o.pages.put(Mark::Transit, idx, true);
        return ObjLook::Restore;
    }
    match o.frame(idx) {
        None => ObjLook::Gone,
        Some(frame) => {
            o.pages.install_begin(idx);
            ObjLook::Frame { frame, write }
        }
    }
}

/// What [`memobj_claim_restore`] found.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RestoreClaim {
    /// The page is out and the caller owns the way back (as `ObjLook::Restore`).
    Claimed,
    /// The page is in memory.
    Resident,
    /// A store or another restore is moving it: wait, ask again.
    Moving,
    /// The object is gone or the page is past it.
    Gone,
}

/// Claim the restore of page `idx` of the object `r` names without a fault:
/// what the admission of a process that pins memory does for every page of
/// the objects it holds.
pub fn memobj_claim_restore(r: u32, idx: usize) -> RestoreClaim {
    let mut regions = MEMOBJS.lock();
    let Ok(i) = live_index(&regions, r) else { return RestoreClaim::Gone };
    let o = &mut regions[i];
    if idx >= o.page_count {
        return RestoreClaim::Gone;
    }
    if o.pages.has(Mark::Transit, idx) {
        return RestoreClaim::Moving;
    }
    if !o.pages.has(Mark::Out, idx) {
        return RestoreClaim::Resident;
    }
    o.pages.put(Mark::Transit, idx, true);
    RestoreClaim::Claimed
}

/// Does reclaim leave the memory of `tid`'s Domain alone ([`Host::pins_memory`])?
/// What `MEMOBJ_RESTORE` asks before it restores for the caller.
pub fn memobj_holder_pins(tid: u32) -> bool {
    holder_key(tid).is_some_and(memobj_key_pins)
}

/// Does reclaim leave the memory of the Domain `key` alone? 0 names none.
pub(crate) fn memobj_key_pins(key: u32) -> bool {
    key != 0 && host().pins_memory(key).is_some()
}

/// The packed reference and page count of the first swappable object at or after
/// slot `from` that `tid` holds and has a page out or moving, and where to go on.
pub fn memobj_out_object_of(tid: u32, from: usize) -> Option<(usize, u32, usize)> {
    let key = holder_key(tid)?;
    out_object(from, |h| h.key == key)
}

/// [`memobj_out_object_of`] for every process of the Domain `key`: what its
/// lock brings back (`pager::restore_domain_objects`).
pub fn memobj_out_object_in_domain(key: u32, from: usize) -> Option<(usize, u32, usize)> {
    out_object(from, |h| h.key == key)
}

fn out_object(from: usize, holds: impl Fn(&MemHolder) -> bool) -> Option<(usize, u32, usize)> {
    let regions = MEMOBJS.lock();
    (from..regions.len())
        .find(|&i| {
            let o = &regions[i];
            o.active && o.attrs & ATTR_SWAPPABLE != 0 && away_pages(o) != 0 && o.holders.iter().any(|h| h.refs > 0 && holds(h))
        })
        .map(|i| (i + 1, regions[i].ident, regions[i].page_count))
}

/// Does `tid`, holding `r`, pin its memory while a page is out or moving?
/// Admission brings those pages back; a later map is refused rather than waited.
/// Once the holder exists no take reaches the object.
pub fn memobj_pins_with_pages_away(tid: u32, r: u32) -> Result<bool, MemObjError> {
    let pins = memobj_holder_pins(tid);
    let regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    Ok(away_pages(&regions[i]) != 0 && pins)
}

/// End the hold a [`memobj_fault_look`] `Frame` answer put on `r`.
pub fn memobj_install_done_ref(r: u32, idx: usize) {
    let mut regions = MEMOBJS.lock();
    if let Ok(i) = live_index(&regions, r) {
        regions[i].pages.install_end(idx);
    }
}

/// The restore of page `idx` has its bytes in `frame`: the page is resident
/// again. `false` when the object ended meanwhile (the caller frees the frame).
pub fn memobj_restore_install(r: u32, idx: usize, frame: usize) -> bool {
    let mut regions = MEMOBJS.lock();
    let Ok(i) = live_index(&regions, r) else { return false };
    let o = &mut regions[i];
    if !o.pages.has(Mark::Transit, idx) || !o.pages.has(Mark::Out, idx) || o.frame(idx).is_some() {
        return false;
    }
    // Charged in the hold that clears `out`: an object that ends right after
    // gives back what is resident, this page included, and the charge is there.
    if o.charge_key != 0 {
        host().charge_restore(o.charge_key);
    }
    o.set_frame(idx, frame);
    o.pages.put(Mark::Out, idx, false);
    o.pages.put(Mark::Transit, idx, false);
    true
}

/// The restore of page `idx` failed: the page stays out, free for another try.
pub fn memobj_restore_abort(r: u32, idx: usize) {
    let mut regions = MEMOBJS.lock();
    if let Ok(i) = live_index(&regions, r) {
        regions[i].pages.put(Mark::Transit, idx, false);
    }
}

/// Pages of `o` that are out or moving: what a MOVE or a clone is refused for.
///
/// Canary `swap-away-guards-canary`: nothing is ever away.
pub(super) fn away_pages(o: &MemObj) -> u32 {
    if cfg!(feature = "swap-away-guards-canary") { 0 } else { out_or_moving(o) }
}

/// Pages with no charge: out (a restore in flight included) or being stored.
pub(super) fn out_or_moving(o: &MemObj) -> u32 {
    if !o.pages.any(Mark::Transit) {
        return o.pages.count(Mark::Out);
    }
    runs(0, o.page_count).map(|(k, _)| (o.pages.bits(Mark::Out, k) | o.pages.bits(Mark::Transit, k)).count_ones()).sum()
}
