// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Copy-on-write clones: the share, the break, and the sole owner that takes its frame back.

use super::*;

#[cfg(test)]
pub(super) static SOLE_FRAME_SCANS: AtomicU32 = AtomicU32::new(0);

/// What a test runs once at a [`step`].
#[cfg(test)]
pub(super) type Step = SpinLock<Option<fn()>>;

/// Between a break's copy and its swap.
#[cfg(test)]
pub(super) static COPIED: Step = SpinLock::new(None);
/// Between the count and the mark of [`take_back`].
#[cfg(test)]
pub(super) static COUNTED: Step = SpinLock::new(None);
/// Between a clone's share and its slot.
#[cfg(test)]
pub(super) static SHARED: Step = SpinLock::new(None);

#[cfg(test)]
fn step(at: &Step) {
    let hook = at.lock().take();
    if let Some(hook) = hook {
        hook();
    }
}

/// Page `page`, marked shared, is the object's alone again: the count of its frame goes back to "one holder", and the mark goes.
/// `false`, nothing changed: somebody else counts the frame.
/// `o` is borrowed from the locked table across both, and a clone counts under that lock. One that came between them would mark a frame
/// two objects have, and this would take the source's mark away: its next writable map would write into the clone.
fn take_back(o: &mut MemObj, page: usize) -> bool {
    if !o.frame(page).is_some_and(crate::cow::page_forget_if_sole) {
        return false;
    }
    #[cfg(test)]
    step(&COUNTED);
    o.pages.put(Mark::Cow, page, false);
    true
}

/// [`take_back`] for every page marked shared.
pub(super) fn reclaim_sole_frames(region: &mut MemObj) {
    #[cfg(test)]
    SOLE_FRAME_SCANS.fetch_add(1, Ordering::Relaxed);
    if !region.pages.any(Mark::Cow) {
        return;
    }
    for page in 0..region.page_count {
        if region.pages.has(Mark::Cow, page) {
            take_back(region, page);
        }
    }
}

/// Break page `page` of the object `r` names out of a COW share: it gets a
/// frame of its own holding the same bytes, and the frame it shared loses one
/// holder. `Ok(())` for a page that is not shared, which another break of it may
/// have seen to while this one copied. `Busy` while any holder has
/// the object mapped: the PTEs of a mapping name the old frame and a break
/// would leave them reading it. Alloc and copy happen outside the table lock.
pub fn memobj_cow_break(r: u32, page: usize) -> Result<(), MemObjError> {
    let (old, key, _held) = {
        let mut regions = MEMOBJS.lock();
        let i = live_index(&regions, r)?;
        let o = &mut regions[i];
        if page >= o.page_count {
            return Err(MemObjError::BadArg);
        }
        if !o.pages.has(Mark::Cow, page) {
            return Ok(());
        }
        if o.holders.iter().any(MemHolder::fixes_frames) {
            return Err(MemObjError::Busy);
        }
        let old = o.frame(page).unwrap_or(0);
        let Some(held) = crate::cow::HeldFrame::shared(old) else {
            // The other object let go of the frame (freed, or broke its own copy first): no copy.
            // Mutant `memobj-sole-mark-unlocked`: the lock is dropped between the count and the mark.
            return if take_back(o, page) { Ok(()) } else { Err(MemObjError::Busy) };
        };
        (old, o.generation, held)
    };
    // The copy, with no lock held. A second thread breaking the same page
    // races here: whoever finds the bit still set after the allocation swaps,
    // the other frees its copy.
    let fresh = crate::pmm::alloc_page().map_err(|_| MemObjError::NoMem)?;
    // `_held` keeps `old` allocated.
    crate::pmm::copy_frame(crate::addr::PhysAddr::new(old), fresh);
    #[cfg(test)]
    step(&COPIED);
    let mut regions = MEMOBJS.lock();
    let live = live_index(&regions, r).ok().filter(|&i| regions[i].generation == key);
    let still = live.filter(|&i| {
        let o = &regions[i];
        o.frame(page) == Some(old) && o.pages.has(Mark::Cow, page) && !o.holders.iter().any(MemHolder::fixes_frames)
    });
    let Some(i) = still else {
        // Mutant `memobj-lost-break-busy`: a page another break made private is refused.
        // Mutant `memobj-lost-break-blind`: one that is shared again is not.
        let private = live.is_some_and(|i| !regions[i].pages.has(Mark::Cow, page));
        drop(regions);
        crate::pmm::free_page(fresh);
        return if private { Ok(()) } else { Err(MemObjError::Busy) };
    };
    let o = &mut regions[i];
    // Canary `memobj-cow-no-break-canary`: the bit goes and the frame stays, so
    // the two objects write the same bytes.
    if !cfg!(feature = "memobj-cow-no-break-canary") {
        o.set_frame(page, fresh.as_usize());
    }
    o.pages.put(Mark::Cow, page, false);
    drop(regions);
    // The object's share of `old` is given up; `_held` frees it if every other sharer has gone.
    crate::cow::page_decref_kept(old);
    Ok(())
}

/// Give every page of the object its own frame ([`memobj_cow_break`] for each
/// shared page): what a write mapping of a clone does first.
pub fn memobj_cow_break_all(r: u32) -> Result<(), MemObjError> {
    let d = memobj_describe_ref(r)?;
    if d.cow_shared != 0 {
        for page in 0..d.page_count {
            memobj_cow_break(r, page)?;
        }
    }
    Ok(())
}

/// Clone `src` into a new Anon object of `owner_task`'s Domain, charged there.
/// Copy-on-write unless a holder maps the source writable (then the clone copies
/// now); neither may map writable until [`memobj_cow_break_all`]. `tid` holds a
/// reference. `Busy` while a page is out or an install is in flight. Paged is `BadArg`.
pub fn memobj_clone(tid: u32, src: u32, owner_task: u32, perms: MemPerms) -> Result<u32, MemObjError> {
    let (Some(holder), Some(owner_key)) = (holder_key(tid), holder_key(owner_task)) else {
        return Err(MemObjError::BadArg);
    };
    let spec = MemSpec::anon(perms);
    let d = memobj_describe_ref(src)?;
    if !matches!(d.kind, MemKind::Anon | MemKind::Contig) {
        return Err(MemObjError::BadArg);
    }
    if d.purge == PurgeState::Purged {
        return Err(MemObjError::Purged);
    }
    make_room(owner_key)?;
    let n = d.page_count;
    let key = charge_key_of(owner_task);
    charge_region(key, n)?;
    let uncharge = || uncharge_region(key, n);

    let Some(mut pages) = PageMap::full(n) else {
        uncharge();
        return Err(MemObjError::NoMem);
    };
    let lazy = match clone_begin(src, holder, n, &mut pages) {
        Ok(lazy) => lazy,
        Err(e) => {
            uncharge();
            return Err(e);
        }
    };

    let result = if lazy {
        #[cfg(test)]
        step(&SHARED);
        let claimed = claim_slot(owner_key, n, &mut pages, &spec, key, None);
        if claimed.is_err() {
            // The source may have broken its page meanwhile: then this was the frame's last holder.
            // Mutant `memobj-refused-clone-leaks`: the frame is nobody's.
            pages.each_frame(&mut |g| {
                if crate::cow::page_decref(g.pa) {
                    crate::pmm::free_page(crate::addr::PhysAddr::new(g.pa));
                }
            });
        }
        claimed
    } else {
        copy_into_new(&pages, n, owner_key, &spec, key)
    };
    clone_end(src, holder, !lazy, lazy && result.is_err());
    if result.is_err() {
        uncharge();
    }
    result
}

/// Take `tid`'s temporary reference and snapshot the frames of `src` into
/// `pages`. `true`: they are shared copy-on-write. `false`: the caller copies, and
/// the kernel's reference keeps the frames in place until [`clone_end`].
pub(super) fn clone_begin(src: u32, holder: u32, n: usize, pages: &mut PageMap) -> Result<bool, MemObjError> {
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, src)?;
    if regions[i].purge == PurgeState::Purged {
        return Err(MemObjError::Purged);
    }
    // A page that is out has no frame to share or copy. A leaf an install
    // wrote and has not yet covered may still be writable after a protect,
    // which `may_write_frames` cannot see: no snapshot until it is.
    // Canary `clone-install-ignored-canary`: installs in flight are not asked.
    let installing = regions[i].pages.installing() && !cfg!(feature = "clone-install-ignored-canary");
    if away_pages(&regions[i]) != 0 || installing {
        return Err(MemObjError::Busy);
    }
    let o = &mut regions[i];
    acquire_locked(o, holder).ok_or(MemObjError::Closed)?;
    let writable_somewhere = o.holders.iter().any(MemHolder::may_write_frames);
    for k in 0..n {
        if let Some(p) = o.frame(k) {
            pages.set_frame(k, p);
        }
    }
    let is_pipe = pipe_header(o).is_some();
    if !writable_somewhere && !is_pipe && o.kind == MemKind::Anon && share_frames(o, pages, n) {
        return Ok(true);
    }
    // Purge and swap leave an object the kernel holds.
    if acquire_locked(o, MEMOBJ_KERNEL_OWNER).is_none() {
        let freed = holder_index(o, holder).map(|idx| drop_refs_locked(o, idx, 1));
        drop(regions);
        if let Some(f) = freed {
            f.free();
        }
        return Err(MemObjError::Busy);
    }
    Ok(false)
}

/// One more sharer on each of the `n` frames of `pages`, all or none; the object's pages and the clone's are then copy-on-write.
fn share_frames(o: &mut MemObj, pages: &mut PageMap, n: usize) -> bool {
    let shared = (0..n).take_while(|&k| pages.frame(k).is_some_and(|p| crate::cow::page_addref(p).is_ok())).count();
    if shared == n {
        for (k, mask) in runs(0, n) {
            o.pages.add(Mark::Cow, k, mask);
            pages.add(Mark::Cow, k, mask);
        }
        return true;
    }
    // The object holds each of them, and the table is locked.
    (0..shared).filter_map(|k| pages.frame(k)).for_each(crate::cow::page_decref_kept);
    false
}

/// Give back what [`clone_begin`] took, whichever way the clone ended. `tid` may
/// have had no reference before (then its holder entry goes with it) or others.
/// `reclaim`: a failed share left the pages marked shared with nobody.
pub(super) fn clone_end(src: u32, holder: u32, pinned: bool, reclaim: bool) {
    let mut regions = MEMOBJS.lock();
    let freed = live_index(&regions, src).ok().and_then(|i| {
        if reclaim {
            reclaim_sole_frames(&mut regions[i]);
        }
        let idx = holder_index(&regions[i], holder)?;
        Some(drop_refs_locked(&mut regions[i], idx, 1))
    });
    drop(regions);
    if let Some(f) = freed {
        f.free();
    }
    if pinned {
        memobj_frames_unpin(src);
    }
}

/// The eager half of [`memobj_clone`]: a fresh frame per page of the `n` of `src`
/// holding the same bytes, published as a new object.
fn copy_into_new(src: &PageMap, n: usize, owner_key: u32, spec: &MemSpec, key: u32) -> Result<u32, MemObjError> {
    let mut fresh = fill(MemKind::Anon, n)?;
    for (from, to) in (0..n).filter_map(|k| Some((src.frame(k)?, fresh.frame(k)?))) {
        // SAFETY: `from` is held live by the caller's reference, `to` is ours; one granule each.
        unsafe {
            core::ptr::copy_nonoverlapping(
                crate::addr::phys_to_virt(from) as *const u8,
                crate::addr::phys_to_virt(to) as *mut u8,
                azos_arch::PAGE_SIZE,
            );
        }
    }
    let claimed = claim_slot(owner_key, n, &mut fresh, spec, key, None);
    if claimed.is_err() {
        free_frames(&fresh);
    }
    claimed
}
