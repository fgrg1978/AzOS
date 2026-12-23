// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Recorded mappings: booking one, a fork's copy, taking it back, its access, and the leaves that go with it.

use super::*;

/// Does `tid` already map `shm_id`? One VA per holder, so release can find it.
/// A second map would be an alias the refcount could free under.
pub fn memobj_has_mapping(tid: u32, shm_id: u32) -> bool {
    let Some(m) = Mapper::of(tid) else { return false };
    let regions = MEMOBJS.lock();
    regions.get(shm_id as usize).is_some_and(|o| o.active && o.holders.iter().any(|h| m.maps(h)))
}

/// [`memobj_has_mapping`] for a packed reference.
pub fn memobj_has_mapping_ref(tid: u32, r: u32) -> Result<bool, MemObjError> {
    let m = Mapper::of(tid).ok_or(MemObjError::Closed)?;
    let regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    Ok(regions[i].holders.iter().any(|h| m.maps(h)))
}

/// `tid`'s recorded mapping as `(va, pages)`, without clearing it. A fork asks this.
pub fn memobj_mapping_of_ref(tid: u32, r: u32) -> Result<Option<(usize, usize)>, MemObjError> {
    let m = Mapper::of(tid).ok_or(MemObjError::Closed)?;
    let regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    Ok(regions[i].holders.iter()
        .find(|h| m.maps(h))
        .map(|h| (h.map_va, h.map_pages)))
}

/// Is `tid`'s recorded mapping of `r` one the authority it was made under let
/// write: writable now, or raisable by a `protect`? `false` with no mapping.
pub fn memobj_mapping_may_write_ref(tid: u32, r: u32) -> bool {
    let Some(m) = Mapper::of(tid) else { return false };
    let regions = MEMOBJS.lock();
    live_index(&regions, r).is_ok_and(|i| regions[i].holders.iter().find(|h| m.maps(h)).is_some_and(|h| h.map_write || h.map_max_write))
}

/// Record that `tid` mapped `r` at `va` for `pages` pages.
/// `Ok(false)` means the caller must undo the mapping: an unrecorded one lets
/// release free pages under a live PTE.
pub fn memobj_note_mapping_ref(
    tid: u32,
    r: u32,
    space: SpaceRef,
    va: usize,
    pages: usize,
    access: MapAccess,
) -> Result<bool, MemObjError> {
    memobj_note_mapping_at_ref(tid, r, space, va, 0, pages, access)
}

/// [`memobj_note_mapping_ref`] for pages `off..off + pages`: a file window starts inside the cache.
pub fn memobj_note_mapping_at_ref(
    tid: u32,
    r: u32,
    space: SpaceRef,
    va: usize,
    off: usize,
    pages: usize,
    access: MapAccess,
) -> Result<bool, MemObjError> {
    let key = holder_key(tid).ok_or(MemObjError::Closed)?;
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    if va == 0 || pages == 0 {
        return Ok(false);
    }
    let access = MapAccess { write: access.write && !(regions.contained && regions[i].paged.is_some() && !cfg!(feature = "contain-booked-as-given-canary")), ..access };
    let noted = note_mapping_locked(&mut regions[i], key, space, va, off, pages, access);
    // A new mapping can fill a cached gap.
    // Canary `memobj-resolve-stale-canary`: it does not move the epoch.
    regions.map_epoch += u64::from(noted && !cfg!(feature = "memobj-resolve-stale-canary"));
    Ok(noted)
}

/// The mapping of `r` that `tid` booked at `va` was made under `lease`: [`memobj_revoke_mapping_ref`] of another lease leaves it.
pub fn memobj_lease_mapping_ref(tid: u32, r: u32, va: usize, lease: u32) {
    let Some(m) = Mapper::of(tid) else { return };
    let mut regions = MEMOBJS.lock();
    let Ok(i) = live_index(&regions, r) else { return };
    if let Some(h) = regions[i].holders.iter_mut().find(|h| h.is_at(m, va)) {
        h.map_lease = lease;
    }
}

/// Begin a map: one hold refuses a write of shared frames and a second map (`Busy`),
/// copies the first frames into `pages`, and marks the holder building so a clone copies, a
/// break waits and a purge leaves the object. Install leaves unlocked; end with
/// [`memobj_map_commit_ref`] or [`memobj_map_abandon_ref`]. An object longer than `pages` hands out the rest through
/// [`memobj_map_frames_ref`]: the frames stay while the map is being built. `Closed` if there is no reference or no frame.
pub fn memobj_map_begin_ref(tid: u32, r: u32, write: bool, pages: &mut [usize]) -> Result<(), MemObjError> {
    let key = holder_key(tid).ok_or(MemObjError::Closed)?;
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let o = &mut regions[i];
    if o.purge == PurgeState::Purged {
        return Err(MemObjError::Purged);
    }
    if write && o.pages.any(Mark::Cow) {
        return Err(MemObjError::Busy);
    }
    let resident = Some(o.pages.all_in(Mark::Resident, 0, o.page_count)).filter(|_| pages.len() <= o.page_count).ok_or(MemObjError::Closed)?;
    // A page that is out has no leaf: the first access restores it.
    if !resident && (o.attrs & ATTR_SWAPPABLE == 0 || cfg!(feature = "swap-map-needs-frames-canary")) {
        return Err(MemObjError::Closed);
    }
    for (k, slot) in pages.iter_mut().enumerate() {
        *slot = o.frame(k).unwrap_or(0);
    }
    let h = o.holders.iter_mut().find(|h| h.refs > 0 && h.key == key).ok_or(MemObjError::Closed)?;
    if h.map_va != 0 || h.building {
        return Err(MemObjError::Busy);
    }
    h.building = true;
    h.build_write = write;
    Ok(())
}

/// The frames of `pages.len()` pages from `first`, 0 for one that is out, of an object `tid` is building a map of.
pub fn memobj_map_frames_ref(tid: u32, r: u32, first: usize, pages: &mut [usize]) -> Result<(), MemObjError> {
    let key = holder_key(tid).ok_or(MemObjError::Closed)?;
    let regions = MEMOBJS.lock();
    let o = &regions[live_index(&regions, r)?];
    if !o.holders.iter().any(|h| h.refs > 0 && h.key == key && h.building) {
        return Err(MemObjError::Closed);
    }
    for (k, slot) in pages.iter_mut().enumerate() {
        *slot = o.frame(first + k).unwrap_or(0);
    }
    Ok(())
}

/// Book the leaves of [`memobj_map_begin_ref`]. `Ok(false)`: the holder lost its
/// references (revoke, MOVE); the caller removes the leaves and the pin waits for exit.
pub fn memobj_map_commit_ref(tid: u32, r: u32, space: SpaceRef, va: usize, pages: usize, access: MapAccess) -> Result<bool, MemObjError> {
    let key = holder_key(tid).ok_or(MemObjError::Closed)?;
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    if !regions[i].holders.iter().any(|h| h.refs > 0 && h.key == key && h.building) {
        return Ok(false);
    }
    let noted = note_mapping_locked(&mut regions[i], key, space, va, 0, pages, access);
    regions.map_epoch += u64::from(noted && !cfg!(feature = "memobj-resolve-stale-canary"));
    drop(regions);
    booking_ended(r);
    Ok(noted)
}

/// The holder's leaves are no longer in flight. A fault that saw [`ObjLook::Wait`]
/// looks again; the wake runs only if one waited. Table unlocked.
///
/// Canary `booking-wake-skipped-canary`: nobody is woken.
fn booking_ended(r: u32) {
    let waited = {
        let mut regions = MEMOBJS.lock();
        live_index(&regions, r).is_ok_and(|i| core::mem::take(&mut regions[i].booking_waited))
    };
    if waited && !cfg!(feature = "booking-wake-skipped-canary") {
        crate::pager::store_ended();
    }
}

/// The map of [`memobj_map_begin_ref`] will not be booked and may have left
/// leaves it cannot name: the holder's reference stays pinned until its exit.
pub fn memobj_map_abandon_ref(tid: u32, r: u32) {
    let Some(key) = holder_key(tid) else { return };
    let mut regions = MEMOBJS.lock();
    if let Ok(i) = live_index(&regions, r) {
        if let Some(h) = regions[i].holders.iter_mut().find(|h| h.refs > 0 && h.key == key) {
            h.pinned = true;
            h.building = false;
        }
    }
    drop(regions);
    booking_ended(r);
}

/// [`memobj_take_mapping_ref`] for a caller that removes the leaves after this
/// hold: they stay counted until [`memobj_unmap_end_ref`].
pub fn memobj_unmap_begin_ref(tid: u32, r: u32) -> Result<Option<(usize, usize)>, MemObjError> {
    let m = Mapper::of(tid).ok_or(MemObjError::Closed)?;
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let region = &mut regions[i];
    let write = region.holders.iter().any(|h| m.maps(h) && h.map_write);
    let taken = take_mapping_locked(region, m);
    if taken.is_some() {
        if let Some(h) = region.holders.iter_mut().find(|h| h.refs > 0 && h.key == m.key) {
            h.building = true;
            h.build_write = write;
        }
    }
    Ok(taken)
}

/// A fork child's page table, as [`memobj_inherit_ref`] uses it: the parent's
/// leaves for the mapping are copied in, read back and given their access
/// there. `leaf` and `set_write` run under the object table's lock, as a
/// protect's leaf rewrite does.
#[cfg(any(test, feature = "ktest", feature = "personality-linux", feature = "personality-foreign"))]
pub trait ChildLeaves {
    /// Copy the parent's leaves; `false` (none left behind) when they could not be.
    fn copy(&mut self) -> bool;
    /// The frame the leaf at `va` names and whether it is writable.
    fn leaf(&self, va: usize) -> Option<(usize, bool)>;
    /// Give every leaf of the mapping the write permission `write`, or take it away.
    fn set_write(&mut self, write: bool);
    /// Remove every leaf of the mapping.
    fn remove(&mut self);
}

/// Give `child` `parent`'s mapping of `r` at `va` for `pages` in `root`.
/// The child is building, with writable leaves, until booked, so a clone copies,
/// a break waits and a release is refused. Booking copies the parent's access
/// and checks every leaf names the object's frame. `Closed`: no mapping, no
/// child reference, or a foreign leaf. `Busy`: the child already maps or builds,
/// or the access is writable over frames a clone shares. `NoMem`: the copy failed.
/// On error nothing is booked and no leaf is left.
#[cfg(any(test, feature = "ktest", feature = "personality-linux", feature = "personality-foreign"))]
pub fn memobj_inherit_ref(
    parent: u32,
    child: u32,
    r: u32,
    space: SpaceRef,
    va: usize,
    pages: usize,
    leaves: &mut impl ChildLeaves,
) -> Result<MapAccess, MemObjError> {
    let (Some(parent), Some(child)) = (Mapper::of(parent), holder_key(child)) else {
        return Err(MemObjError::Closed);
    };
    inherit_begin(parent, child, r, va, pages)?;
    if !leaves.copy() {
        unmap_end_key(child, r);
        return Err(MemObjError::NoMem);
    }
    inherit_commit(parent, child, r, space, va, pages, leaves).inspect(|_| booking_ended(r)).inspect_err(|_| {
        leaves.remove();
        unmap_end_key(child, r);
    })
}

#[cfg(any(test, feature = "ktest", feature = "personality-linux", feature = "personality-foreign"))]
fn inherit_begin(parent: Mapper, child: u32, r: u32, va: usize, pages: usize) -> Result<(), MemObjError> {
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let o = &mut regions[i];
    if !o.holders.iter().any(|h| parent.maps(h) && h.map_va == va && h.map_pages == pages) {
        return Err(MemObjError::Closed);
    }
    let h = o.holders.iter_mut().find(|h| h.refs > 0 && h.key == child).ok_or(MemObjError::Closed)?;
    if h.map_va != 0 || h.building {
        return Err(MemObjError::Busy);
    }
    h.building = true;
    // Canary `memobj-inherit-unmarked-canary`: the copied leaves count as read-only.
    h.build_write = !cfg!(feature = "memobj-inherit-unmarked-canary");
    Ok(())
}

#[cfg(any(test, feature = "ktest", feature = "personality-linux", feature = "personality-foreign"))]
fn inherit_commit(
    parent: Mapper,
    child: u32,
    r: u32,
    space: SpaceRef,
    va: usize,
    pages: usize,
    leaves: &mut impl ChildLeaves,
) -> Result<MapAccess, MemObjError> {
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let o = &mut regions[i];
    if !o.holders.iter().any(|h| h.refs > 0 && h.key == child && h.building && h.map_va == 0) {
        return Err(MemObjError::Closed);
    }
    let (mut access, off) = o
        .holders
        .iter()
        .find(|h| parent.maps(h) && h.map_va == va && h.map_pages == pages)
        .map(|h| (MapAccess { write: h.map_write, max_write: h.map_max_write }, h.map_off))
        .ok_or(MemObjError::Closed)?;
    if access.write && o.pages.any(Mark::Cow) {
        return Err(MemObjError::Busy);
    }
    let page = PAGE_BYTES;
    if off.checked_add(pages).is_none_or(|end| end > o.page_count) || pages > MAX_MEMOBJ_PAGES {
        return Err(MemObjError::Closed);
    }
    // A swappable object may have pages with no leaf (out, or restored by
    // another mapper): the child faults them in. A leaf that is there names the
    // object's frame.
    let sparse = o.attrs & ATTR_SWAPPABLE != 0 && !cfg!(feature = "swap-inherit-dense-canary");
    if (0..pages).any(|k| match leaves.leaf(va + k * page) {
        Some((f, _)) => Some(f) != o.frame(off + k),
        None => !sparse,
    }) {
        return Err(MemObjError::Closed);
    }
    leaves.set_write(access.write);
    // A frame that refuses write (code, a frame the kernel shares) leaves the
    // child read-only, as its record then says.
    if access.write && !leaves_agree(leaves, va, pages, true, sparse) {
        access.write = false;
        leaves.set_write(false);
    }
    if !leaves_agree(leaves, va, pages, access.write, sparse) || !note_mapping_locked(o, child, space, va, off, pages, access) {
        return Err(MemObjError::Closed);
    }
    regions.map_epoch += u64::from(!cfg!(feature = "memobj-resolve-stale-canary"));
    Ok(access)
}

/// Is every leaf of the mapping at `va` with write permission `write`, and
/// (unless `sparse`) present?
#[cfg(any(test, feature = "ktest", feature = "personality-linux", feature = "personality-foreign"))]
fn leaves_agree(leaves: &impl ChildLeaves, va: usize, pages: usize, write: bool, sparse: bool) -> bool {
    (0..pages).all(|k| leaves.leaf(va + k * azos_arch::PAGE_SIZE).map_or(sparse, |(_, w)| w == write))
}

/// The leaves of [`memobj_unmap_begin_ref`] are gone, on every hart.
pub fn memobj_unmap_end_ref(tid: u32, r: u32) {
    if let Some(key) = holder_key(tid) {
        unmap_end_key(key, r)
    }
}

fn unmap_end_key(key: u32, r: u32) {
    let mut regions = MEMOBJS.lock();
    if let Ok(i) = live_index(&regions, r) {
        if let Some(h) = regions[i].holders.iter_mut().find(|h| h.refs > 0 && h.key == key) {
            h.building = false;
        }
    }
    drop(regions);
    booking_ended(r);
}

/// The access a recorded mapping has and the most it may be given back
/// ([`MemHolder::map_write`], [`MemHolder::map_max_write`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MapAccess {
    pub write: bool,
    pub max_write: bool,
}

impl MapAccess {
    /// Writable now, and may stay so.
    pub const RW: MapAccess = MapAccess { write: true, max_write: true };
    /// Read-only, and may not be made writable.
    pub const RO: MapAccess = MapAccess { write: false, max_write: false };
}

/// Clear and return `tid`'s recorded mapping of `shm_id` as `(va, pages)`.
/// Call this before `memobj_release` and unmap the range: a reference dropped
/// while the dropper still has PTEs would return pages to the PMM under a live mapping.
pub fn memobj_take_mapping(tid: u32, shm_id: u32) -> Option<(usize, usize)> {
    let m = Mapper::of(tid)?;
    let mut regions = MEMOBJS.lock();
    regions.get(shm_id as usize).filter(|o| o.active)?;
    let region = &mut regions[shm_id as usize];
    // A map or unmap the exiting task left in flight has no address space to
    // finish in: nothing remains that the marker protects.
    if let Some(h) = region.holders.iter_mut().find(|h| h.refs > 0 && h.key == m.key) {
        h.building = false;
    }
    take_mapping_locked(region, m)
}

/// [`memobj_take_mapping`] through a packed reference.
pub fn memobj_take_mapping_ref(tid: u32, r: u32) -> Result<Option<(usize, usize)>, MemObjError> {
    let m = Mapper::of(tid).ok_or(MemObjError::Closed)?;
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    Ok(take_mapping_locked(&mut regions[i], m))
}

/// A munmap is about to clear the leaves of `tid`'s mapping of `r` at `va`: until [`memobj_take_mapping_written_ref`] they count as in flight, so no page of the window is taken for clean in between (the record stays, and the leaves it names are gone).
pub fn memobj_unmap_hold_ref(tid: u32, r: u32, va: usize) -> Result<(), MemObjError> {
    let m = Mapper::of(tid).ok_or(MemObjError::Closed)?;
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let h = regions[i].holders.iter_mut().find(|h| h.is_at(m, va)).ok_or(MemObjError::Closed)?;
    h.building = true;
    h.build_write = h.map_write;
    Ok(())
}

/// [`memobj_take_mapping_ref`] of the mapping at `va`, whose record goes with every page marked written: a map undone.
pub fn memobj_take_mapping_at_ref(tid: u32, r: u32, va: usize) -> Result<Option<(usize, usize)>, MemObjError> {
    memobj_take_mapping_written_ref(tid, r, va, u64::MAX)
}

/// [`memobj_take_mapping_ref`] of the mapping at `va` after the leaves are cleared and shot down, which read the pages `written` names as written (bit `i` is the window's part `i`, [`written_part`]): only those are marked dirty.
/// Ends [`memobj_unmap_hold_ref`].
pub fn memobj_take_mapping_written_ref(tid: u32, r: u32, va: usize, written: u64) -> Result<Option<(usize, usize)>, MemObjError> {
    let m = Mapper::of(tid).ok_or(MemObjError::Closed)?;
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    if let Some(h) = regions[i].holders.iter_mut().find(|h| h.is_at(m, va)) {
        h.building = false;
    }
    Ok(take_mapping_written_locked(&mut regions[i], m, va, written))
}

/// Pin `tid`'s references on the region a packed reference names
/// ([`MemHolder::pinned`]): for `SYS_MO_MAP` when a map fails after its
/// reference was taken, which may leave PTEs no record names. From then on the
/// typed release keeps one of `tid`'s references; the exit gives it back.
/// `Ok(false)` if `tid` holds no reference; `Stale` as the other forms.
pub fn memobj_pin_ref(tid: u32, r: u32) -> Result<bool, MemObjError> {
    let key = holder_key(tid).ok_or(MemObjError::Closed)?;
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    match regions[i].holders.iter_mut().find(|h| h.refs > 0 && h.key == key) {
        Some(h) => {
            h.pinned = true;
            Ok(true)
        }
        None => Ok(false),
    }
}

/// What a map through a capability may be.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MapGrant {
    pub r: u32,
    pub desc: MemDesc,
    /// Writable only when the object is read-write and the capability holds `WRITE`.
    /// An attenuated SHARE maps the same object read-only.
    pub writable: bool,
}

/// Change `tid`'s recorded mapping of `r` to `write`. The record and the page
/// table move together ([`ProtectHook`]). `MissingPerms` past [`MapAccess::max_write`];
/// `Busy` on an incomplete downgrade or while a clone shares frames a write would reach;
/// `Closed` when `tid` has no mapping.
pub fn memobj_protect_ref(tid: u32, r: u32, write: bool) -> Result<(), MemObjError> {
    let m = Mapper::of(tid).ok_or(MemObjError::Closed)?;
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let region = &mut regions[i];
    reclaim_sole_frames(region);
    let shared = region.pages.any(Mark::Cow);
    // A file's mapping is written or not by its record alone: containment owns the difference between `map_write` and `map_max_write`.
    if region.paged.is_some() && !cfg!(feature = "file-protect-reaches-canary") {
        return Err(MemObjError::BadArg);
    }
    let h = region
        .holders
        .iter_mut()
        .find(|h| m.maps(h))
        .ok_or(MemObjError::Closed)?;
    // Canary `memobj-protect-max-canary`: any mapping may be made writable.
    if write && !h.map_max_write && !cfg!(feature = "memobj-protect-max-canary") {
        return Err(MemObjError::Cap(CapError::MissingPerms));
    }
    if write && shared {
        return Err(MemObjError::Busy);
    }
    // The leaves change under the table lock, as a MOVE's unmap does: the
    // record's root is a live address space (`map_space`).
    let (root, va, pages) = (h.root(), h.map_va, h.map_pages);
    let protect = PROTECT_HOOK.get().ok_or(MemObjError::Busy)?;
    let covered = protect(root, va, pages, write, region.attrs & ATTR_SWAPPABLE != 0);
    if !write && covered != pages && !cfg!(feature = "protect-short-count-canary") {
        return Err(MemObjError::Busy);
    }
    h.map_write = write;
    Ok(())
}

// The holder table is the mapping list: a frame does not name its object, so a
// revoke or a page drop walks the records and never a page table.

/// A holder is pinned or has leaves in flight: PTEs the mapping list does not name.
pub(super) fn any_pinned(region: &MemObj) -> bool {
    region.holders.iter().any(|h| (h.refs > 0 && h.pinned) || h.leaves_in_flight())
}

/// Leaves the take cleared under the table and has yet to shoot down: the space
/// they were in, the first address and the pages.
pub(super) type Shot = Option<(SpaceRef, usize, usize)>;

/// Calls between the first leaf they clear and the end of their shootdown, or the hold that marks what the leaves had written.
static OWED: AtomicU32 = AtomicU32::new(0);

/// Taken before the first clear. The shootdown runs with no lock: an unmap meanwhile finds no leaf, and a translation still live.
pub(super) struct Owed;

impl Owed {
    pub(super) fn begin() -> Self {
        OWED.fetch_add(1, Ordering::AcqRel);
        Owed
    }
}

impl Drop for Owed {
    fn drop(&mut self) {
        OWED.fetch_sub(1, Ordering::Release);
    }
}

/// May a leaf the caller found absent still be cached by a CPU? Asked after the look, by who gives the address back.
pub fn memobj_shots_owed() -> bool {
    // With the release of the clear: the absent leaf seen means its `Owed` is seen too, or that its shootdown is over.
    fence(Ordering::Acquire);
    OWED.load(Ordering::Acquire) != 0
}

/// Clear page `idx`'s leaf in every recorded mapping that reaches it, no
/// shootdown; mappings whose leaf went go into `shots`. `false`: a translation
/// the clear may not touch, and the frame stays. Table lock held.
///
/// Canary `take-refused-leaf-ignored-canary`: a refused leaf counts as none.
pub(super) fn clear_frame_in(region: &MemObj, idx: usize, shots: &mut [Shot; MAX_MEMOBJ_HOLDERS]) -> bool {
    let page = azos_arch::PAGE_SIZE;
    let Some(clear) = LEAF_CLEAR_HOOK.get() else { return true };
    let mut clean = true;
    for (h, shot) in region.holders.iter().zip(shots.iter_mut()) {
        let Some(space) = h.map_space.filter(|_| h.maps_page(idx)) else { continue };
        match clear(space.root(), h.map_va + (idx - h.map_off) * page) {
            LeafClear::Absent => {}
            LeafClear::Cleared { va, pages, .. } => *shot = Some((space, va, pages)),
            LeafClear::Refused => clean = cfg!(feature = "take-refused-leaf-ignored-canary") && clean,
        }
    }
    clean
}

/// The shootdowns [`clear_frame_in`] left, with no lock held. Until this returns
/// the frame is read by nobody. An ended space is skipped: an ASID is never
/// issued twice in a generation and a reused root takes a fresh one
/// (`azos_sched::asid`); a generation rollover flushes every hart first
/// (`tlb_gen`); a root's tables are not freed while a hart still holds the root
/// (`vmm::destroy_user_pagetable`).
///
/// Canary `take-shootdown-under-table-canary`: the caller still holds the table.
/// Canary `take-dead-space-shot-canary`: an ended space is shot down as well.
pub(super) fn shoot_down(shots: &[Shot]) {
    let Some(shoot) = SHOOTDOWN_HOOK.get() else { return };
    for &(space, va, pages) in shots.iter().flatten() {
        if space.live() || cfg!(feature = "take-dead-space-shot-canary") {
            shoot(space.root(), va, pages);
        }
    }
}

/// Remove page `idx` of `region`'s PTE from every recorded mapping that reaches
/// it; how many. Table lock held.
pub(super) fn unmap_frame_in(region: &MemObj, idx: usize) -> usize {
    let page = azos_arch::PAGE_SIZE;
    let mut spaces = 0;
    for h in region.holders.iter().filter(|h| h.maps_page(idx)) {
        unmap_range(h.root(), h.map_va + (idx - h.map_off) * page, 1);
        spaces += 1;
    }
    spaces
}

/// Moves when a mapping was removed without its address space hearing of it.
/// A space checks the epoch before each `mmap` and `munmap` and rescans only
/// when it moved. One epoch for all spaces: a MOVE knows the root, not the space.
static STALE_EPOCH: AtomicU64 = AtomicU64::new(0);

pub(super) fn note_stale() {
    STALE_EPOCH.fetch_add(1, Ordering::Release);
}

/// The stale-mapping epoch ([`STALE_EPOCH`]).
pub fn memobj_stale_epoch() -> u64 {
    STALE_EPOCH.load(Ordering::Acquire)
}

/// Does the object `r` names book a mapping at `va` of the address space
/// rooted at `root`? `false` for an object that is gone.
pub fn memobj_books_ref(r: u32, root: usize, va: usize) -> bool {
    let regions = MEMOBJS.lock();
    let Ok(i) = live_index(&regions, r) else { return false };
    regions[i].holders.iter().any(|h| h.is_mapped() && h.root() == root && h.map_va == va)
}

/// Keep a volatile object from being purged while its mapping is built.
/// Leaves are installed before the record is booked; a purge in between would
/// free frames under them. Takes the kernel reference [`memobj_purge_volatile`]
/// respects; give it back with [`memobj_frames_unpin`]. `Ok(false)` if not
/// volatile, `Purged` if already gone, `Closed` if the holder table is full.
#[cfg(any(test, feature = "ktest", feature = "personality-linux", feature = "personality-foreign"))]
pub fn memobj_pin_for_map(r: u32) -> Result<bool, MemObjError> {
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let o = &mut regions[i];
    if o.attrs & ATTR_VOLATILE == 0 {
        return Ok(false);
    }
    if o.purge == PurgeState::Purged {
        return Err(MemObjError::Purged);
    }
    acquire_locked(o, MEMOBJ_KERNEL_OWNER).ok_or(MemObjError::Closed)?;
    Ok(true)
}
