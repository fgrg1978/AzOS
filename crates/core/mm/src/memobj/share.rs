// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Copy-on-write clones: the share, the break, and the sole owner that takes its frame back.

use super::*;

#[cfg(test)]
pub(super) static SOLE_FRAME_SCANS: AtomicU32 = AtomicU32::new(0);

/// Run once between a break's copy and its swap.
#[cfg(test)]
pub(super) static COPIED: SpinLock<Option<fn()>> = SpinLock::new(None);

/// Pages marked shared whose other sharer has gone: the frame is this object's
/// alone again (count back to "one holder"), so the mark goes. The
/// compare-and-swap tells a sole owner from one a fresh clone just joined.
pub(super) fn reclaim_sole_frames(region: &mut MemObj) {
    #[cfg(test)]
    SOLE_FRAME_SCANS.fetch_add(1, Ordering::Relaxed);
    if !region.pages.any(Mark::Cow) {
        return;
    }
    for page in 0..region.page_count {
        if region.pages.has(Mark::Cow, page) {
            let p = region.frame(page).unwrap_or(0);
            if crate::cow::page_is_sole(p) && crate::cow::page_forget_if_sole(p) {
                region.pages.put(Mark::Cow, page, false);
            }
        }
    }
}

/// Break page `page` of the object `r` names out of a COW share: it gets a
/// frame of its own holding the same bytes, and the frame it shared loses one
/// holder. `Ok(())` for a page that is not shared. `Busy` while any holder has
/// the object mapped: the PTEs of a mapping name the old frame and a break
/// would leave them reading it. Alloc and copy happen outside the table lock.
pub fn memobj_cow_break(r: u32, page: usize) -> Result<(), MemObjError> {
    let (old, key, held) = {
        let regions = MEMOBJS.lock();
        let i = live_index(&regions, r)?;
        let o = &regions[i];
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
        (old, o.generation, crate::cow::HeldFrame::shared(old))
    };
    // The last sharer keeps the frame: the other object let go of it (freed, or
    // broke its own copy first), so nothing is left to protect from. The share
    // count is dropped back to "one holder" with the compare-and-swap that tells
    // a clone taken in the meantime (it would be above one) from a sole owner.
    let Some(_held) = held else {
        if !crate::cow::page_forget_if_sole(old) {
            return Err(MemObjError::Busy);
        }
        let mut regions = MEMOBJS.lock();
        if let Ok(i) = live_index(&regions, r) {
            if regions[i].generation == key && regions[i].frame(page) == Some(old) {
                regions[i].pages.put(Mark::Cow, page, false);
            }
        }
        return Ok(());
    };
    // The copy, with no lock held. A second thread breaking the same page
    // races here: whoever finds the bit still set after the allocation swaps,
    // the other frees its copy.
    let fresh = crate::pmm::alloc_page().map_err(|_| MemObjError::NoMem)?;
    // `_held` keeps `old` allocated.
    crate::pmm::copy_frame(crate::addr::PhysAddr::new(old), fresh);
    #[cfg(test)]
    {
        let h = COPIED.lock().take();
        if let Some(h) = h {
            h();
        }
    }
    let mut regions = MEMOBJS.lock();
    let still = live_index(&regions, r).ok().filter(|&i| {
        let o = &regions[i];
        o.generation == key
            && o.frame(page) == Some(old)
            && o.pages.has(Mark::Cow, page)
            && !o.holders.iter().any(MemHolder::fixes_frames)
    });
    let Some(i) = still else {
        drop(regions);
        crate::pmm::free_page(fresh);
        return Err(MemObjError::Busy);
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
    let _ = crate::cow::page_decref(old);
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
        let claimed = claim_slot(owner_key, n, &mut pages, &spec, key, None);
        if claimed.is_err() {
            pages.each_frame(&mut |g| {
                let _ = crate::cow::page_decref(g.pa);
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
    for p in (0..shared).filter_map(|k| pages.frame(k)) {
        let _ = crate::cow::page_decref(p);
    }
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
