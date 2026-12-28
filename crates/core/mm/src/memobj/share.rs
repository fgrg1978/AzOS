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
/// Between two holds of a walk over an object's pages.
#[cfg(test)]
pub(super) static LET_GO: Step = SpinLock::new(None);

#[cfg(test)]
pub(super) fn step(at: &Step) {
    let hook = at.lock().take();
    if let Some(hook) = hook {
        hook();
    }
}

/// The table goes to whoever waits for it: a walk over an object's pages does [`RUN`] of them in one hold.
pub(super) fn let_go(regions: impl core::ops::DerefMut<Target = MemObjTable>) {
    drop(regions);
    #[cfg(test)]
    step(&LET_GO);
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

/// The walk that takes back the pages of an object which nobody shares any more ([`take_back`]). It ends at the first one still
/// shared: the object is shared then, whatever the marks after it say.
pub(super) struct Settle {
    ident: u32,
    from: usize,
}

impl Settle {
    pub(super) const fn new() -> Self {
        Settle { ident: 0, from: 0 }
    }

    /// Pages of `o` were taken back and more may be: let the table go and ask again. `false`: a page that is marked now is shared.
    #[must_use = "a walk not at its end has not said whether the object is shared"]
    pub(super) fn more(&mut self, o: &mut MemObj) -> bool {
        #[cfg(test)]
        SOLE_FRAME_SCANS.fetch_add(1, Ordering::Relaxed);
        if self.ident != o.ident {
            *self = Settle { ident: o.ident, from: 0 };
        }
        let mut taken = 0;
        while let Some(page) = o.pages.next(Mark::Cow, self.from).filter(|_| taken < RUN) {
            if !take_back(o, page) {
                break;
            }
            self.from = page + 1;
            taken += 1;
        }
        taken != 0
    }
}

/// The table locked, and the slot of `r`, whose marks are of shared pages when `asks` says the caller needs to know.
#[track_caller]
pub(super) fn lock_settled(
    r: u32, asks: impl Fn(&MemObj) -> bool,
) -> Result<(SpinLockGuard<'static, MemObjTable>, usize), MemObjError> {
    let mut settle = Settle::new();
    loop {
        let mut regions = MEMOBJS.lock();
        let i = live_index(&regions, r)?;
        if !asks(&regions[i]) || !settle.more(&mut regions[i]) {
            return Ok((regions, i));
        }
        let_go(regions);
    }
}

/// Every page keeps its frame for now: a mapping or the kernel names it, or a clone has counted some of them and not yet all.
fn frames_stay(o: &MemObj) -> bool {
    o.sharing != 0 || o.holders.iter().any(MemHolder::fixes_frames)
}

/// Break page `page` of the object `r` names out of a COW share: it gets a
/// frame of its own holding the same bytes, and the frame it shared loses one
/// holder. `Ok(())` for a page that is not shared, which another break of it may
/// have seen to while this one copied. `Busy` while any holder has
/// the object mapped: the PTEs of a mapping name the old frame and a break
/// would leave them reading it. `Busy` too while a clone of a large object is half way. Alloc and copy happen outside the table lock.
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
        if frames_stay(o) {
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
        o.frame(page) == Some(old) && o.pages.has(Mark::Cow, page) && !frames_stay(o)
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
            drop_shares(&pages);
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

/// Take a reference that is kept for the clone in the row of `holder` and snapshot the frames of `src` into
/// `pages`. `true`: they are shared copy-on-write. `false`: the caller copies, and
/// the kernel's reference keeps the frames in place until [`clone_end`].
///
/// The table goes between two runs of pages. The first run is marked in the hold that looked at the holders, and a marked page
/// keeps its mark until the last one has it ([`MemObj::sharing`]): nobody begins to write the object meanwhile, so the clone is
/// the source as the last hold finds it.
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
    if let Some(hi) = holder_index(o, holder) {
        o.holders[hi].kept += 1;
    }
    let written = o.holders.iter().any(MemHolder::may_write_frames) || pipe_header(o).is_some();
    if !written && o.kind == MemKind::Anon {
        o.sharing += 1;
        let shared = each_run(regions, src, n, |o, page| {
            // Every frame of an Anon object has a count.
            let Some(p) = o.frame(page).filter(|&p| crate::cow::page_addref(p).is_ok()) else {
                o.sharing -= 1;
                return Err(MemObjError::Busy);
            };
            pages.set_frame(page, p);
            o.pages.put(Mark::Cow, page, true);
            pages.put(Mark::Cow, page, true);
            Ok(())
        });
        return match shared {
            Ok(mut regions) => {
                regions[i].sharing -= 1;
                Ok(true)
            }
            // The object ends between two holds with the Domain that clones it, or with the one that pays if nobody took it.
            Err(e) => {
                drop_shares(pages);
                clone_end(src, holder, false, true);
                Err(e)
            }
        };
    }
    // Purge, swap and a break leave the frames of an object the kernel holds.
    if acquire_locked(o, MEMOBJ_KERNEL_OWNER).is_none() {
        let freed = drop_kept_locked(o, holder);
        drop(regions);
        if let Some(f) = freed {
            f.free();
        }
        return Err(MemObjError::Busy);
    }
    let regions = each_run(regions, src, n, |o, page| {
        if let Some(p) = o.frame(page) {
            pages.set_frame(page, p);
        }
        Ok(())
    })?;
    drop(regions);
    Ok(false)
}

/// `f` on each of the `n` pages of `src`, [`RUN`] of them in one hold of the table, the first in the caller's. The last hold is the
/// caller's again. `Stale`: the object ended between two holds.
fn each_run(
    mut regions: SpinLockGuard<'static, MemObjTable>, src: u32, n: usize, mut f: impl FnMut(&mut MemObj, usize) -> Result<(), MemObjError>,
) -> Result<SpinLockGuard<'static, MemObjTable>, MemObjError> {
    for first in (0..n).step_by(RUN) {
        if first != 0 {
            let_go(regions);
            regions = MEMOBJS.lock();
        }
        let i = live_index(&regions, src)?;
        (first..n.min(first + RUN)).try_for_each(|page| f(&mut regions[i], page))?;
    }
    Ok(regions)
}

/// Give back the count a clone took on each frame of `pages`. The source may have ended or broken a page meanwhile: then this was the
/// frame's last holder.
/// Mutant `memobj-refused-clone-leaks`: the frame is nobody's.
fn drop_shares(pages: &PageMap) {
    pages.each_frame(&mut |g| {
        if crate::cow::page_decref(g.pa) {
            crate::pmm::free_page(crate::addr::PhysAddr::new(g.pa));
        }
    });
}

/// Give back what [`clone_begin`] took, whichever way the clone ended. The Domain may
/// have let go of its other references meanwhile (then its holder entry goes with this one) or taken more.
/// `reclaim`: a failed share left the pages marked shared with nobody.
pub(super) fn clone_end(src: u32, holder: u32, pinned: bool, reclaim: bool) {
    if pinned {
        memobj_frames_unpin(src);
    }
    let freed = lock_settled(src, |_| reclaim).ok().and_then(|(mut regions, i)| drop_kept_locked(&mut regions[i], holder));
    if let Some(f) = freed {
        f.free();
    }
}

/// The eager half of [`memobj_clone`]: a fresh frame per page of the `n` of `src`
/// holding the same bytes, published as a new object.
fn copy_into_new(src: &PageMap, n: usize, owner_key: u32, spec: &MemSpec, key: u32) -> Result<u32, MemObjError> {
    let mut fresh = fill(MemKind::Anon, n)?;
    for (from, to) in (0..n).filter_map(|k| Some((src.frame(k)?, fresh.frame(k)?))) {
        crate::pmm::copy_frame(crate::addr::PhysAddr::new(from), crate::addr::PhysAddr::new(to));
    }
    let claimed = claim_slot(owner_key, n, &mut fresh, spec, key, None);
    if claimed.is_err() {
        free_frames(&fresh);
    }
    claimed
}
