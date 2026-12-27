// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A file's page cache: fills, reads and writes, write-back, the clean drop, forget and resize.

use super::*;
use crate::pmm::NewFrames;

// The backing runs with no lock held (it may wait on the medium). Look, do the
// I/O, then re-check the object before installing into an empty slot. A page
// being written back is pinned by `Mark::Flushing`, which every free and rewrite honours.

/// Fills attempted when the page was dropped between the two lock holds.
/// More than this is a pressure storm: `Busy`.
const PAGED_TRIES: usize = 4;

/// Why a Paged operation failed: the object's refusal or the file's.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PagedError {
    Obj(MemObjError),
    Io(PageIoError),
}

impl From<MemObjError> for PagedError {
    fn from(e: MemObjError) -> Self {
        PagedError::Obj(e)
    }
}

/// What the cache holds of the first run of a Paged object, for the tests.
#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PagedInfo {
    /// The file page (in the build's page units) that page 0 of the object is.
    pub first: u64,
    /// The file's size in bytes, as the cache clamps to it.
    pub size: u64,
    /// Bit `i`: page `i` has a frame (is in the cache).
    pub resident: u64,
    /// Bit `i`: page `i` has to be written back before it can be dropped
    /// (written, or under a writable mapping).
    pub dirty: u64,
    /// Bit `i`: page `i` is being written back now, by another caller, or a
    /// write-back has taken its dirty state from a leaf and not yet marked it
    /// here. Its write is not complete until the bit is clear.
    pub in_flight: u64,
}

pub(super) fn paged_slot(regions: &MemObjTable, r: u32) -> Result<usize, MemObjError> {
    let i = live_index(regions, r)?;
    if regions[i].kind == MemKind::Paged && regions[i].paged.is_some() {
        Ok(i)
    } else {
        Err(MemObjError::BadArg)
    }
}

fn paged_file_off(st: &PagedState, idx: usize) -> u64 {
    // `memobj_create_paged` checked that the whole window's byte offsets fit.
    (st.first + idx as u64) * azos_arch::PAGE_SIZE as u64
}

/// Is a writable mapping of the object reaching page `idx`? A page under one may be written with no record the cache can
/// read ([`dirty::scan_locked`] reads one when the CPU keeps it), so a frame is not dropped from under it.
pub(super) fn writable_mapped(region: &MemObj, idx: usize) -> bool {
    region.holders.iter().any(|h| h.map_write && h.maps_page(idx))
}

/// Must page `idx` be written back before its frame can go: written since the
/// last write-back, or under a writable mapping.
fn must_flush(region: &MemObj, idx: usize) -> bool {
    region.pages.has(Mark::Dirty, idx) || writable_mapped(region, idx)
}

/// Page cache of a file from `first_page` on: a place for `pages` pages, whatever its size now, of a
/// file `file_size` bytes long. Kernel-owned, no frame yet; [`memobj_paged_close_ref`]
/// ends the kernel's reference. `BadArg` for an empty, oversized, or overflowing
/// window; `Full` for a full table.
pub fn memobj_create_paged(
    backing: &'static dyn PageBacking,
    key: PageKey,
    first_page: u64,
    pages: usize,
    file_size: u64,
    perms: MemPerms,
) -> Result<u32, MemObjError> {
    if pages == 0 || pages > MAX_MEMOBJ_PAGES {
        return Err(MemObjError::BadArg);
    }
    let fits = first_page
        .checked_add(pages as u64)
        .and_then(|end| end.checked_mul(azos_arch::PAGE_SIZE as u64))
        .is_some();
    if !fits {
        return Err(MemObjError::BadArg);
    }
    let spec = MemSpec { kind: MemKind::Paged, perms, attrs: 0, device_visible: false };
    let st = PagedState { backing, key, first: first_page, size: file_size, hand: 0, wasted: 0, balance: 0, cuts: 0, scans: 0, users: 0, maps: 0, pinned: false };
    claim_slot(MEMOBJ_KERNEL_OWNER, pages, &mut PageMap::new(pages), &spec, 0, Some(st))
}

/// Bring page `idx` of Paged object `r` into the cache if it is not there, and the pages after it up to `end` that a reader in
/// order wants next. `Ok` with no page there: look again.
fn paged_page_in(r: u32, idx: usize, end: usize) -> Result<(), PagedError> {
    match fill(r, idx, end, None) {
        // The page itself may still be read.
        Err(PagedError::Io(_)) if end > idx + 1 => fill(r, idx, idx + 1, None),
        other => other,
    }
}

/// Read a window of `r` that starts at `idx`, in one call to the file, and cache what of it is still missing: a racing fill that
/// won keeps its frame. The file is read outside every lock. `for_reader`: the Domain it is read ahead for, which does not wait
/// for page `idx`; `None`: the running task waits.
pub(super) fn fill(r: u32, idx: usize, end: usize, for_reader: Option<u32>) -> Result<(), PagedError> {
    let (st, n, missing) = {
        let regions = MEMOBJS.lock();
        let i = paged_slot(&regions, r)?;
        let o = &regions[i];
        if idx >= o.page_count {
            return Err(MemObjError::BadArg.into());
        }
        if o.frame(idx).is_some() {
            return Ok(());
        }
        let st = o.paged.ok_or(MemObjError::BadArg)?;
        (st, ahead::window(o, &st, idx, end.min(o.page_count)), o.pages.missing(idx))
    };
    let ahead = for_reader.is_some();
    let payer = for_reader.unwrap_or_else(|| host().current_domain());
    // Real-time and locked Domains wait for the page they asked for and no other.
    let n = if n > 1 && !ahead && host().pins_memory(payer).is_some() { 1 } else { n };
    make_cache_room(r, payer, n);
    // What of it is not linked drops after the table is unlocked.
    let mut spare = Spare::take(missing).ok_or(MemObjError::NoMem)?;
    // One run of frames, so that the file is asked once; each is freed by itself.
    let together = if n > 1 { NewFrames::zeroed(n).ok() } else { None };
    let (mut fresh, n) = match together {
        Some(run) => (run, n),
        None => (NewFrames::zeroed(1).map_err(|_| MemObjError::NoMem)?, 1),
    };
    crate::pager::fill_page(st.backing, &st.key, paged_file_off(&st, idx), st.size, fresh.bytes()).map_err(PagedError::Io)?;
    let base = fresh.hand_over().as_usize();
    let free = |k: usize| crate::pmm::free_page(crate::addr::PhysAddr::new(base + k * PAGE_BYTES));
    let mut kept = 0u64;
    let answer = {
        let mut regions = MEMOBJS.lock();
        match paged_slot(&regions, r) {
            // The file's name moved meanwhile and the bytes may be another's, or it was cut and they may be past its end.
            // The caller finds no page and asks again. Canary `fill-after-cut-canary`: a cut is not looked at.
            Ok(i) if regions[i].paged.is_some_and(|now| now.key != st.key || (now.cuts != st.cuts && !cfg!(feature = "fill-after-cut-canary"))) => Ok(()),
            // `link` is short only when a forget cut what was there at the look: the caller asks again.
            Ok(i) if !regions[i].pages.link(idx, &mut spare) => Ok(()),
            Ok(i) => {
                let o = &mut regions[i];
                for k in 0..n {
                    if o.frame(idx + k).is_some() {
                        continue;
                    }
                    let pa = base + k * PAGE_BYTES;
                    o.set_frame(idx + k, pa);
                    let _ = crate::pmm::set_frame_modifier(pa, crate::frame::F_FILE, true);
                    o.pages.set_payer(idx + k, cache_share::add(payer));
                    o.pages.put(Mark::Ahead, idx + k, ahead || k != 0);
                    kept |= 1 << k;
                }
                // The next window is asked for in the middle of this one, or as soon as the reader enters one read for it.
                let trigger = if ahead { 0 } else { n / 2 };
                if (ahead || n >= 4) && kept >> trigger & 1 != 0 {
                    o.pages.put(Mark::Trigger, idx + trigger, true);
                }
                Ok(())
            }
            Err(e) => Err(PagedError::from(e)),
        }
    };
    (0..n).filter(|&k| kept >> k & 1 == 0).for_each(free);
    answer
}

/// Pages a Domain at its share, or a full cache, gives back before more come in: a window at least.
const EVICT: usize = RUN;
/// Pages looked at for them in one hold.
const EVICT_LOOK: usize = 4 * EVICT;

/// Before Domain `payer` brings `n` pages of `r` in: a Domain at its share gives back clean pages of its own, of this file first (a
/// stream leaves them behind it), written back when none is clean; a full cache gives back anybody's. What is mapped for
/// writing or pinned stays, so the share is passed only by pages that cannot go. No lock held.
fn make_cache_room(r: u32, payer: u32, n: usize) {
    if cache_share::no_row(payer) {
        for i in 0..slots() {
            // The slot may be another file's in the next hold: what is passed over then keeps its row until the next sweep.
            let mut from = Some(0);
            while let Some(k) = from {
                let mut regions = MEMOBJS.lock();
                let o = &mut regions[i];
                from = if o.paged.is_some() { o.pages.repay(k, cache_share::sweeper()) } else { None };
            }
        }
    }
    match cache_share::over(payer, n) {
        None => {}
        Some(cache_share::NONE) => {
            memobj_paged_drop_clean(EVICT);
        }
        Some(row) => {
            if evict_own(r, row) == 0 {
                let _ = memobj_paged_writeback_ref(r);
                evict_own(r, row);
            }
        }
    }
}

/// Up to [`EVICT`] clean pages that count for `row`: of `r` from where its last look ended, then of the other files.
fn evict_own(r: u32, row: cache_share::Row) -> usize {
    let mut dropped = 0;
    let first = LAYOUT.idx(r) as usize;
    for i in core::iter::once(first).chain((0..slots()).filter(|&i| i != first)) {
        let mut freed = Reclaim::new();
        let mut regions = MEMOBJS.lock();
        let o = &mut regions[i];
        let pages = o.page_count;
        if !o.active || any_pinned(o) {
            continue;
        }
        let Some(from) = o.paged.map(|st| st.hand) else { continue };
        let (mut at, mut looked) = (from, 0);
        while looked < EVICT_LOOK && dropped < EVICT {
            let Some(idx) = o.pages.next(Mark::Resident, at) else {
                at = 0;
                break;
            };
            at = idx + 1;
            looked += 1;
            if o.pages.payer(idx) == row && droppable(o, idx) {
                evict(o, idx, &mut freed);
                dropped += 1;
            }
        }
        if let Some(st) = o.paged.as_mut() {
            st.hand = if at < pages { at } else { 0 };
        }
        drop(regions);
        freed.free();
        if dropped >= EVICT {
            break;
        }
    }
    record_purge(0, azos_decision::numbers::Purged::PageCache, dropped);
    dropped
}

/// Take a [`droppable`] page out of every mapping and of the cache.
fn evict(o: &mut MemObj, idx: usize, freed: &mut Reclaim) {
    unmap_frame_in(o, idx);
    ahead::evicted(o, idx);
    freed.take(o, idx);
}

/// Can the frame of page `idx` go now, with nothing written?
fn droppable(o: &MemObj, idx: usize) -> bool {
    o.pages.installs(idx) == 0 && !o.pages.has(Mark::Flushing, idx) && !must_flush(o, idx)
}

/// Frame of page `idx` of the Paged object `r`, filled from the file if uncached.
/// `write` dirties it. The frame belongs to the cache and a clean-page drop may
/// free it at once: only the tests, which drop nothing, hold it unpinned.
/// `Obj(Cap(MissingPerms))` for `write` on read-only, `Obj(BadArg)` past the
/// window or not Paged, `Obj(Busy)` if the page keeps being dropped, `Io` if the
/// file cannot be read, `Obj(NoMem)` without a frame.
#[cfg(test)]
pub(super) fn memobj_paged_frame_ref(r: u32, idx: usize, write: bool) -> Result<usize, PagedError> {
    paged_frame(r, idx, idx + 1, write, false)
}

/// [`memobj_paged_frame_mapped_ref`] with no holder asked, for the tests.
#[cfg(test)]
pub(super) fn memobj_paged_frame_pinned_ref(r: u32, idx: usize, write: bool) -> Result<usize, PagedError> {
    paged_frame(r, idx, idx + 1, write, true)
}

/// One more user of the file object `r` (a region over it, or a mapper about to make one).
pub fn memobj_paged_users_add_ref(r: u32) {
    let mut regions = MEMOBJS.lock();
    if let Ok(i) = paged_slot(&regions, r) {
        if let Some(st) = regions[i].paged.as_mut() {
            st.users = st.users.saturating_add(1);
        }
    }
}

/// [`memobj_paged_users_add_ref`] for a file region: the first one pins the
/// file on its backing, so a mapping keeps it alive as an open does.
pub fn memobj_paged_region_add_ref(r: u32) {
    let pin = {
        let mut regions = MEMOBJS.lock();
        paged_slot(&regions, r).ok().and_then(|i| regions[i].paged.as_mut()).and_then(|st| {
            st.users = st.users.saturating_add(1);
            st.maps = st.maps.saturating_add(1);
            (st.maps == 1 && !core::mem::replace(&mut st.pinned, true)).then_some((st.backing, st.key))
        })
    };
    if let Some((b, key)) = pin {
        b.pin(&key);
    }
}

/// [`memobj_paged_users_drop_ref`] for a file region: the last one lets the
/// file go.
pub fn memobj_paged_region_drop_ref(r: u32) {
    region_drop(r, false);
}

/// [`memobj_paged_region_drop_ref`] under a group's mm_lock: the last unpin,
/// which may sleep in the filesystem, waits for [`memobj_paged_unpins_due`].
pub fn memobj_paged_region_drop_later_ref(r: u32) {
    region_drop(r, true);
}

static UNPINS_DUE: AtomicBool = AtomicBool::new(false);

fn region_drop(r: u32, later: bool) {
    let last = {
        let mut regions = MEMOBJS.lock();
        paged_slot(&regions, r).ok().and_then(|i| regions[i].paged.as_mut()).and_then(|st| {
            st.users = st.users.saturating_sub(1);
            let had = st.maps > 0;
            st.maps = st.maps.saturating_sub(1);
            let last = had && st.maps == 0 && st.pinned;
            st.pinned &= !last || later;
            last.then_some((st.backing, st.key))
        })
    };
    match last {
        Some(_) if later => UNPINS_DUE.store(true, Ordering::Release),
        Some((b, key)) => b.unpin(&key),
        None => {}
    }
}

/// Runs the unpins [`memobj_paged_region_drop_later_ref`] left; called with no
/// group's mm_lock held.
pub fn memobj_paged_unpins_due() {
    if !UNPINS_DUE.load(Ordering::Acquire) || !UNPINS_DUE.swap(false, Ordering::AcqRel) {
        return;
    }
    let mut from = 0;
    loop {
        let next = {
            let mut regions = MEMOBJS.lock();
            (from..regions.len()).find_map(|i| {
                let active = regions[i].active;
                let st = regions[i].paged.as_mut().filter(|st| active && st.pinned && st.maps == 0)?;
                st.pinned = false;
                Some((i, st.backing, st.key))
            })
        };
        let Some((i, b, key)) = next else { return };
        from = i + 1;
        b.unpin(&key);
    }
}

/// One user less of the file object `r`.
pub fn memobj_paged_users_drop_ref(r: u32) {
    let mut regions = MEMOBJS.lock();
    if let Ok(i) = paged_slot(&regions, r) {
        if let Some(st) = regions[i].paged.as_mut() {
            st.users = st.users.saturating_sub(1);
        }
    }
}

/// The file the object `r` caches has another name now. A fill or a write-back in progress ends with the old one.
pub fn memobj_paged_rekey_ref(r: u32, key: PageKey) {
    let mut regions = MEMOBJS.lock();
    if let Some(st) = paged_slot(&regions, r).ok().and_then(|i| regions[i].paged.as_mut()) {
        st.key = key;
    }
}

/// Is the file the object `r` caches destroyed ([`PageBacking::gone`])?
pub fn memobj_paged_gone_ref(r: u32) -> bool {
    let (b, key) = {
        let regions = MEMOBJS.lock();
        let Some(st) = paged_slot(&regions, r).ok().and_then(|i| regions[i].paged.as_ref()) else { return false };
        (st.backing, st.key)
    };
    b.gone(&key)
}

/// Users of the file object `r`; 0 for an object that is gone.
pub fn memobj_paged_users_ref(r: u32) -> u32 {
    let regions = MEMOBJS.lock();
    paged_slot(&regions, r).ok().and_then(|i| regions[i].paged.as_ref().map(|st| st.users)).unwrap_or(0)
}

/// The frame of page `idx`, read in when it is not cached with what a reader in order wants up to page `end`.
pub(super) fn paged_frame(r: u32, idx: usize, end: usize, write: bool, pin: bool) -> Result<usize, PagedError> {
    for _ in 0..PAGED_TRIES {
        if write {
            let regions = MEMOBJS.lock();
            let i = paged_slot(&regions, r)?;
            if regions[i].perms != MemPerms::ReadWrite {
                return Err(MemObjError::Cap(CapError::MissingPerms).into());
            }
        }
        paged_page_in(r, idx, end)?;
        let mut regions = MEMOBJS.lock();
        let i = paged_slot(&regions, r)?;
        let o = &mut regions[i];
        let Some(phys) = o.frame(idx) else {
            continue; // dropped between the fill and here: bring it in again
        };
        if write {
            o.pages.put(Mark::Dirty, idx, true);
        }
        if pin {
            o.pages.install_begin(idx);
        }
        let due = ahead::used(o, idx);
        drop(regions);
        if due {
            ahead::ask(r, idx, end, host().current_domain());
        }
        return Ok(phys);
    }
    Err(MemObjError::Busy.into())
}

/// The shared body of the Paged reads and writes. `copy` runs with the table locked; where it stops short, so does the
/// transfer, with what it moved.
fn paged_io(r: u32, off: usize, len: usize, write: bool, copy: &mut Move<'_>) -> Result<(usize, usize), PagedError> {
    let page = azos_arch::PAGE_SIZE;
    if write {
        let regions = MEMOBJS.lock();
        let i = paged_slot(&regions, r)?;
        if regions[i].perms != MemPerms::ReadWrite {
            return Err(MemObjError::Cap(CapError::MissingPerms).into());
        }
    }
    let mut done = 0usize;
    let mut newly = 0usize;
    let mut misses = 0usize;
    // A read may go on to the end of the file; a write brings in the pages it touches.
    let end = |idx: usize| if write { idx + 1 } else { MAX_MEMOBJ_PAGES };
    while done < len {
        let mut due = None;
        let step: Result<Option<usize>, PagedError> = {
            let mut regions = MEMOBJS.lock();
            let i = paged_slot(&regions, r)?;
            let o = &mut regions[i];
            let Some(st) = o.paged else { return Err(MemObjError::BadArg.into()) };
            let Some(pos) = off.checked_add(done) else { break };
            let idx = pos / page;
            // The end of the window, or of the file: a short count, not an error.
            let file_pos = st.first.saturating_mul(page as u64).saturating_add(pos as u64);
            if idx >= o.page_count || file_pos >= st.size {
                break;
            }
            let n = (len - done).min(page - pos % page).min((st.size - file_pos).min(usize::MAX as u64) as usize);
            let phys = o.frame(idx).unwrap_or(0);
            if phys == 0 {
                Ok(None)
            } else if write && o.pages.has(Mark::Flushing, idx) {
                // The write-back is reading this frame without the lock.
                drop(regions);
                return if done > 0 { Ok((done, newly)) } else { Err(MemObjError::Busy.into()) };
            } else {
                let at = pos % page;
                // A resident page of the object, with the table locked.
                let Some(moved) = crate::pmm::with_frame_bytes(phys, |frame| copy(done, &mut frame[at..at + n]).min(n)) else {
                    return Err(MemObjError::BadArg.into());
                };
                due = ahead::used(o, idx).then_some(idx);
                if write && moved > 0 {
                    newly += usize::from(!o.pages.has(Mark::Dirty, idx));
                    o.pages.put(Mark::Dirty, idx, true);
                }
                if moved < n {
                    return Ok((done + moved, newly));
                }
                Ok(Some(n))
            }
        };
        if let Some(idx) = due {
            ahead::ask(r, idx, end(idx), host().current_domain());
        }
        match step {
            Ok(Some(n)) => {
                done += n;
                misses = 0;
            }
            Ok(None) => {
                misses += 1;
                if misses > PAGED_TRIES {
                    return if done > 0 { Ok((done, newly)) } else { Err(MemObjError::Busy.into()) };
                }
                let idx = (off + done) / page;
                if let Err(e) = paged_page_in(r, idx, end(idx)) {
                    return if done > 0 { Ok((done, newly)) } else { Err(e) };
                }
            }
            Err(e) => return if done > 0 { Ok((done, newly)) } else { Err(e) },
        }
    }
    Ok((done, newly))
}

/// Read up to `dst.len()` bytes of Paged object `r` from byte `off` of its
/// window. A missing page is read from the file first. A short read is the
/// window or the file ending. The copy holds the table lock, so no frame is
/// held after the call.
pub fn memobj_paged_read_ref(r: u32, off: usize, dst: &mut [u8]) -> Result<usize, PagedError> {
    let len = dst.len();
    memobj_paged_read_with(r, off, len, &mut take_in(dst))
}

/// [`memobj_paged_read_ref`] of `len` bytes, each run of a page handed to `put` with the table locked. A short `put` ends the
/// read with what it took.
pub fn memobj_paged_read_with(r: u32, off: usize, len: usize, put: &mut Move<'_>) -> Result<usize, PagedError> {
    paged_io(r, off, len, false, put).map(|(n, _)| n)
}

/// Write `src` at byte `off` of the Paged window. Stops at the file's end (the
/// cache never lengthens it): bytes written, and how many of those pages were
/// clean (what the file layer charges). `Obj(Cap(MissingPerms))` if read-only,
/// `Obj(Busy)` while the page is being written back.
pub fn memobj_paged_write_ref(r: u32, off: usize, src: &[u8]) -> Result<(usize, usize), PagedError> {
    memobj_paged_write_with(r, off, src.len(), &mut hand_out(src))
}

/// [`memobj_paged_write_ref`] of `len` bytes, each run of a page filled by `take` with the table locked. A short `take` ends
/// the write with what it gave; a page it gave nothing for is not dirtied.
pub fn memobj_paged_write_with(r: u32, off: usize, len: usize, take: &mut Move<'_>) -> Result<(usize, usize), PagedError> {
    paged_io(r, off, len, true, take)
}

/// Write back every dirty page of Paged object `r`, and every page under a
/// writable mapping. The dirty bit clears before the write, so a write during
/// it stays dirty; a failed write is dirty again and is the answer. The caller
/// holds a reference for the call: a freed object would take the frame with it.
/// `Ok` is not "on the backing": a page another caller is writing, or has taken
/// the dirty state of ([`memobj_paged_in_flight_ref`]), is that caller's until it is not.
pub fn memobj_paged_writeback_ref(r: u32) -> Result<usize, PagedError> {
    memobj_paged_writeback_pass(r).map(|(written, _)| written)
}

/// [`memobj_paged_writeback_ref`], and how many pages it left to another caller that is writing them. That write can fail and leave the page
/// dirty, so only a pass that left none has put every page on the backing.
pub fn memobj_paged_writeback_pass(r: u32) -> Result<(usize, usize), PagedError> {
    let next = |k| -> Result<Option<usize>, PagedError> {
        let regions = MEMOBJS.lock();
        Ok(regions[paged_slot(&regions, r)?].pages.next_run(k))
    };
    let (mut k, mut written, mut left) = (0, 0, 0);
    while let Some(at) = next(k)? {
        let (w, l) = writeback_run(r, at)?;
        written += w;
        left += l;
        k = at + 1;
    }
    Ok((written, left))
}

/// [`memobj_paged_writeback_pass`] of one run of pages.
fn writeback_run(r: u32, k: usize) -> Result<(usize, usize), PagedError> {
    let scan = {
        let mut regions = MEMOBJS.lock();
        let i = paged_slot(&regions, r)?;
        let scan = dirty::scan_locked(&regions[i], k);
        dirty::begin(&mut regions[i], &scan);
        scan
    };
    dirty::settle(&scan);
    {
        let mut regions = MEMOBJS.lock();
        let i = paged_slot(&regions, r)?;
        dirty::end(&mut regions[i], &scan);
    }
    let mut written = 0usize;
    let mut next = k * RUN;
    // `Scanning` alone: another caller took the page's dirty state and has not begun its write.
    let left = {
        let regions = MEMOBJS.lock();
        let o = &regions[paged_slot(&regions, r)?];
        (o.pages.bits(Mark::Flushing, k) | o.pages.bits(Mark::Scanning, k) & !o.pages.bits(Mark::Dirty, k)).count_ones() as usize
    };
    loop {
        let (idx, backing, key, off, size, phys) = {
            let mut regions = MEMOBJS.lock();
            let i = paged_slot(&regions, r)?;
            let o = &mut regions[i];
            let Some(st) = o.paged else { return Err(MemObjError::BadArg.into()) };
            // Each page once: one dirtied again behind this pass is the next one's.
            let due = o.pages.bits(Mark::Dirty, k) & !o.pages.bits(Mark::Flushing, k) & o.pages.bits(Mark::Resident, k)
                & !all_pages(next - k * RUN);
            if due == 0 {
                return Ok((written, left));
            }
            let idx = k * RUN + due.trailing_zeros() as usize;
            let Some(phys) = o.frame(idx) else { return Ok((written, left)) };
            next = idx + 1;
            o.pages.put(Mark::Dirty, idx, false);
            o.pages.put(Mark::Flushing, idx, true);
            (idx, st.backing, st.key, paged_file_off(&st, idx), st.size, phys)
        };
        // `Mark::Flushing` is honoured by the clean drop, the forget, the close and the kernel's write; the caller's reference keeps the object, so no last release frees the frame.
        let res = crate::pmm::with_frame_read(phys, |src| crate::pager::write_back_page(backing, &key, off, size, src))
            .unwrap_or(Err(crate::pager::PageIoError::Io));
        {
            let mut regions = MEMOBJS.lock();
            let i = paged_slot(&regions, r)?;
            let o = &mut regions[i];
            o.pages.put(Mark::Flushing, idx, false);
            if res.is_err() {
                o.pages.put(Mark::Dirty, idx, true);
            }
        }
        res.map_err(PagedError::Io)?;
        written += 1;
    }
}

/// Give back up to `max_pages` clean cached frames, across every Paged object.
/// A page goes only if cached, not dirty, not under a writable mapping, not
/// being written back, and its object has no pinned holder (the mapping list
/// could miss a PTE): it is unmapped first, then the frame returns. Dirty pages
/// stay ([`memobj_paged_writeback_ref`]).
pub fn memobj_paged_drop_clean(max_pages: usize) -> usize {
    let mut dropped = 0usize;
    // In rounds of at most one batch of frames ([`Reclaim`]), each given back
    // with the table unlocked; a round resumes at the page it stopped at.
    let (mut from, mut page) = (0usize, 0usize);
    let slots = slots();
    while dropped < max_pages && from < slots {
        let mut freed = Reclaim::new();
        let mut regions = MEMOBJS.lock();
        'objects: for i in from..slots {
            from = i;
            let o = &mut regions[i];
            if o.active && o.kind == MemKind::Paged && !any_pinned(o) {
                while let Some(idx) = o.pages.next(Mark::Resident, page) {
                    if dropped >= max_pages || freed.is_full() {
                        break 'objects;
                    }
                    page = idx + 1;
                    if droppable(o, idx) {
                        evict(o, idx, &mut freed);
                        dropped += 1;
                    }
                }
            }
            (from, page) = (i + 1, 0);
        }
        drop(regions);
        freed.free();
    }
    record_purge(0, azos_decision::numbers::Purged::PageCache, dropped);
    dropped
}

/// What one page-cache reclaim pass did ([`memobj_paged_reclaim`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct PagedReclaim {
    /// Pages written back to their files.
    pub written: usize,
    /// Clean pages whose frames went back to the allocator.
    pub dropped: usize,
    /// Objects whose write-back failed (the file said no): their dirty pages
    /// stay, and only clean pages elsewhere were dropped.
    pub failed: usize,
}

/// The slot index and reference of the first live Paged object at or after
/// slot `from`: the walk of [`memobj_paged_reclaim`]'s write-back, one object
/// per lock hold.
fn paged_object_from(from: usize) -> Option<(usize, u32)> {
    let regions = MEMOBJS.lock();
    (from..regions.len()).find(|&i| regions[i].active && regions[i].kind == MemKind::Paged).map(|i| (i, regions[i].ident))
}

/// Write back every Paged object's dirty pages, then give back up to `max_pages`
/// clean frames (a page just written can go in the same pass). No lock across
/// the file I/O. An object closed between the walk and its write-back is skipped.
pub fn memobj_paged_reclaim(max_pages: usize) -> PagedReclaim {
    let mut out = PagedReclaim::default();
    let mut from = 0;
    while let Some((i, r)) = paged_object_from(from) {
        from = i + 1;
        match memobj_paged_writeback_ref(r) {
            Ok(n) => out.written += n,
            Err(PagedError::Io(_)) => out.failed += 1,
            // Closed since the walk: nothing to write, nothing to drop.
            Err(PagedError::Obj(_)) => {}
        }
    }
    out.dropped = memobj_paged_drop_clean(max_pages);
    out
}

/// Is a page of `r` being written back by another caller, or has a write-back taken its dirty state from a leaf and not yet
/// marked it here? Such a page is not on the backing yet.
pub fn memobj_paged_in_flight_ref(r: u32) -> Result<bool, MemObjError> {
    let regions = MEMOBJS.lock();
    let pages = &regions[paged_slot(&regions, r)?].pages;
    Ok(pages.any(Mark::Flushing) || pages.any(Mark::Scanning))
}

/// [`PagedInfo`] of the Paged object `r` names.
#[cfg(test)]
pub fn memobj_paged_info_ref(r: u32) -> Result<PagedInfo, MemObjError> {
    let regions = MEMOBJS.lock();
    let i = paged_slot(&regions, r)?;
    let o = &regions[i];
    let Some(st) = o.paged else { return Err(MemObjError::BadArg) };
    let resident = o.pages.bits(Mark::Resident, 0);
    let dirty = (0..o.page_count.min(RUN)).filter(|&i| resident & 1 << i != 0 && must_flush(o, i)).fold(0u64, |m, i| m | 1 << i);
    let in_flight = o.pages.bits(Mark::Flushing, 0) | o.pages.bits(Mark::Scanning, 0);
    Ok(PagedInfo { first: st.first, size: st.size, resident, dirty, in_flight })
}

/// Unmap and drop pages `from_idx..` of Paged object `o`, dirty ones too.
/// `Busy`, with nothing dropped, while a holder is pinned (the mapping list
/// could miss a PTE) or a page of the range is being written back.
/// `tail` has room for the runs that go whole.
fn paged_forget_locked(o: &mut MemObj, from_idx: usize, tail: Tail) -> Result<Reclaim, MemObjError> {
    let mut freed = Reclaim::new();
    if from_idx >= o.page_count {
        return Ok(freed);
    }
    if any_pinned(o) || o.pages.installing() || o.pages.any_in(Mark::Flushing, from_idx, o.page_count) {
        return Err(MemObjError::Busy);
    }
    // The leaves of a page that is not resident do not exist: one unmap a mapping, from the first that is to the last.
    let (Some(first), Some(last)) = (o.pages.next(Mark::Resident, from_idx), o.pages.last(Mark::Resident)) else { return Ok(freed) };
    for h in o.holders.iter().filter(|h| h.is_mapped()) {
        let (lo, hi) = (h.map_off.max(first), (h.map_off + h.map_pages).min(last + 1));
        if lo < hi {
            unmap_range(h.root(), h.va_of(lo), hi - lo);
        }
    }
    let run_end = (from_idx / RUN + 1) * RUN;
    while let Some(idx) = o.pages.next(Mark::Resident, from_idx).filter(|&i| i < run_end) {
        freed.take(o, idx);
        o.pages.put(Mark::Dirty, idx, false);
    }
    freed.take_tail(o, from_idx, tail);
    Ok(freed)
}

/// Index in the object of the page that holds file byte `byte`, or past the
/// window when the byte is after it (`page_count` at most).
fn paged_page_of(o: &MemObj, st: &PagedState, byte: u64) -> usize {
    let file_page = byte / azos_arch::PAGE_SIZE as u64;
    file_page.saturating_sub(st.first).min(o.page_count as u64) as usize
}

/// Forget pages of Paged object `r` at or after file byte `from`, dirty and
/// unwritten: the file changed under them. Mappings go first. `Obj(Busy)` while
/// a page is being written back or a holder is pinned: nothing was forgotten.
pub fn memobj_paged_forget_ref(r: u32, from: u64) -> Result<(), PagedError> {
    let tail = Tail::room().ok_or(MemObjError::NoMem)?;
    let mut regions = MEMOBJS.lock();
    let i = paged_slot(&regions, r)?;
    let o = &mut regions[i];
    let Some(st) = o.paged else { return Err(MemObjError::BadArg.into()) };
    // A byte inside page `p` keeps the pages before `p` only.
    let idx = paged_page_of(o, &st, from);
    let freed = paged_forget_locked(o, idx, tail)?;
    if let Some(st) = o.paged.as_mut() {
        st.cuts = st.cuts.wrapping_add(1);
    }
    drop(regions);
    freed.free();
    Ok(())
}

/// The first page a resize of the cache to `new_size` drops.
fn set_size_from(o: &MemObj, st: &PagedState, new_size: u64) -> usize {
    if new_size > st.size { paged_page_of(o, st, st.size) } else { 0 }
}

/// Attach Paged object `r` to a file of `new_size` bytes. The same size is a no-op.
/// A longer file drops the old-end page (zeros past it are file bytes now) and
/// the pages after it; a shorter file drops every page. Dirty pages are written
/// back first, at the old size, and a writable mapping of a page that must go is
/// revoked before that, so a write after the write-back faults and shows as dirty.
/// `Obj(Busy)` if a page that must go stays dirty or in write-back; `Io` if
/// write-back fails (nothing changed).
pub fn memobj_paged_set_size_ref(r: u32, new_size: u64) -> Result<(), PagedError> {
    for _ in 0..PAGED_TRIES {
        // Taken before the look, so that nothing is asked of the allocator under the table lock.
        let tail = Tail::room().ok_or(MemObjError::NoMem)?;
        let old = {
            let regions = MEMOBJS.lock();
            let i = paged_slot(&regions, r)?;
            let o = &regions[i];
            let size = o.paged.map_or(0, |st| st.size);
            if let Some(st) = o.paged.filter(|_| size != new_size) {
                let mut next = set_size_from(o, &st, new_size);
                while let Some(idx) = o.pages.next(Mark::Resident, next) {
                    if writable_mapped(o, idx) {
                        unmap_frame_in(o, idx);
                    }
                    next = idx + 1;
                }
            }
            size
        };
        if old == new_size {
            return Ok(());
        }
        memobj_paged_writeback_ref(r)?;
        let mut regions = MEMOBJS.lock();
        let i = paged_slot(&regions, r)?;
        let o = &mut regions[i];
        let Some(st) = o.paged else { return Err(MemObjError::BadArg.into()) };
        if st.size != old {
            continue; // attached at another size meanwhile: decide again
        }
        let from = set_size_from(o, &st, new_size);
        // Dirtied since the write-back: the loop writes it at the old size.
        if o.pages.any_in(Mark::Dirty, from, o.page_count) {
            continue;
        }
        let freed = paged_forget_locked(o, from, tail)?;
        if let Some(st) = o.paged.as_mut() {
            st.size = new_size;
            st.cuts = st.cuts.wrapping_add(1);
        }
        drop(regions);
        freed.free();
        return Ok(());
    }
    Err(MemObjError::Busy.into())
}

/// End one window's page cache: write back, then drop the kernel's reference.
/// `Obj(Busy)` while another task holds a reference, or after a few passes that
/// each found the pages dirty again. A write-back error leaves the object.
pub fn memobj_paged_close_ref(r: u32) -> Result<(), PagedError> {
    for _ in 0..PAGED_TRIES {
        memobj_paged_writeback_ref(r)?;
        let mut freed = Reclaim::new();
        let mut regions = MEMOBJS.lock();
        let i = paged_slot(&regions, r)?;
        let o = &mut regions[i];
        if total_refs(o) != 1 || o.paged.is_some_and(|st| st.pinned && st.maps == 0) {
            return Err(MemObjError::Busy.into());
        }
        // The one reference is the kernel's, so nothing is mapped.
        if o.pages.any(Mark::Dirty) || o.pages.any(Mark::Flushing) {
            continue; // written again since the pass: flush that too
        }
        let dropped = release_locked(o, MEMOBJ_KERNEL_OWNER, &mut freed);
        drop(regions);
        freed.free();
        return dropped.then_some(()).ok_or(MemObjError::Busy.into());
    }
    Err(MemObjError::Busy.into())
}
