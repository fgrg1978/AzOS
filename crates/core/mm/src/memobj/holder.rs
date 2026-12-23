// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The record of a holder's mapping: who may still reach a page through it, and how it ends.

use super::*;

pub(super) fn note_mapping_locked(region: &mut MemObj, key: u32, space: SpaceRef, va: usize, off: usize, pages: usize, access: MapAccess) -> bool {
    // `mapped_word_locked` forms an atomic at `va`.
    if va % azos_arch::PAGE_SIZE != 0 || off.checked_add(pages).is_none_or(|end| end > region.page_count) {
        return false;
    }
    // None: the Domain maps the object already (memobj_has_mapping), or holds no reference.
    let Some(h) = region.holders.iter_mut().find(|h| h.refs > 0 && h.key == key && h.map_va == 0) else { return false };
    h.map_va = va;
    h.map_pages = pages;
    h.map_off = off;
    h.map_space = Some(space);
    h.map_write = access.write;
    h.map_max_write = access.max_write;
    h.building = false;
    true
}

/// Clear and return the mapping record `m` names: its Domain's, in its space.
pub(super) fn take_mapping_locked(region: &mut MemObj, m: Mapper) -> Option<(usize, usize)> {
    let hi = region.holders.iter().position(|h| m.maps(h))?;
    end_write_mapping_locked(region, hi);
    let h = &mut region.holders[hi];
    let out = (h.map_va, h.map_pages);
    h.clear_mapping();
    Some(out)
}

/// [`take_mapping_locked`] for the mapping at `va`, whose leaves are already cleared (munmap): only the pages `written` names (bit `i` is the window's part `i`, [`written_part`]) are marked.
pub(super) fn take_mapping_written_locked(region: &mut MemObj, m: Mapper, va: usize, written: u64) -> Option<(usize, usize)> {
    let hi = region.holders.iter().position(|h| h.is_at(m, va))?;
    let e = take_ended_locked(region, hi);
    mark_ended_locked(region, &e, written);
    Some((e.va, e.pages))
}

/// A mapping record taken off its holder, whose leaves are still to go: the page-table root, the address and the pages, and what its pages are in the object.
/// Its writable pages are marked with [`mark_ended_locked`] once the leaves are cleared and read.
#[derive(Clone, Copy)]
pub(super) struct Ended {
    pub root: usize,
    pub va: usize,
    pub pages: usize,
    off: usize,
    write: bool,
}

/// The record of holder `hi`, off it, with nothing marked yet.
pub(super) fn take_ended_locked(region: &mut MemObj, hi: usize) -> Ended {
    let h = &mut region.holders[hi];
    let out = Ended { root: h.root(), va: h.map_va, pages: h.map_pages, off: h.map_off, write: h.map_write };
    h.clear_mapping();
    out
}

/// [`take_mapping_locked`] with the page-table root the mapping lives in, marking nothing: the caller clears the leaves, then [`mark_ended_locked`].
pub(super) fn take_mapping_root_locked(region: &mut MemObj, key: u32) -> Option<Ended> {
    let hi = (0..MAX_MEMOBJ_HOLDERS)
        .find(|&i| region.holders[i].refs > 0 && region.holders[i].key == key && region.holders[i].map_va != 0)?;
    Some(take_ended_locked(region, hi))
}

/// Mark dirty every resident page of a writable holder's window, before its record goes: a flush in flight copied the page earlier, and a store after that copy would otherwise reach neither the flusher nor the reclaim.
/// Sound only when no store through the holder can follow: its unmap and shootdown run in this same `MEMOBJS` section,
/// the shootdown of its cleared leaves has returned, the leaves are already gone (munmap), or its space has ended.
pub(super) fn end_write_mapping_locked(region: &mut MemObj, hi: usize) {
    let h = &region.holders[hi];
    if !h.map_write || h.map_va == 0 || cfg!(feature = "file-holder-end-no-dirty-canary") {
        return;
    }
    mark_window_locked(region, h.map_off, h.map_pages, u64::MAX);
}

/// [`end_write_mapping_locked`] for a record already taken: `written` is what the leaf clear read (bit `i` is the window's part `i`).
/// It says nothing of a leaf another call cleared first and has not accounted for ([`Owed`]): every page counts then.
///
/// Mutant `ended-owed-write-lost`: `written` is believed.
pub(super) fn mark_ended_locked(region: &mut MemObj, e: &Ended, written: u64) {
    let written = if memobj_shots_owed() { u64::MAX } else { written };
    if e.write && e.va != 0 && !cfg!(feature = "file-holder-end-no-dirty-canary") {
        mark_window_locked(region, e.off, e.pages, written);
    }
}

/// Mark the resident pages of the window `off..off + pages` that `written` names. Every resident page when a holder is pinned or has leaves in flight (a device or a leaf no record names may have written),
/// as when the CPU keeps no dirty state (the clear then reads every leaf as written).
/// A TLB that cached a leaf dirty stores until the shootdown and the leaf read dirty when it was cleared; a flush that cleared the state and has yet to merge it holds those bits in `scanning`, so no page is lost between the two.
///
/// Canary `unmap-dirty-ignored-canary`: no page is marked. Canary `unmap-all-dirty-canary`: every resident page is, as before the leaf's state was read.
fn mark_window_locked(region: &mut MemObj, off: usize, pages: usize, written: u64) {
    let end = (off + pages).min(region.page_count);
    let written = if cfg!(feature = "unmap-all-dirty-canary") || any_pinned(region) {
        u64::MAX
    } else if cfg!(feature = "unmap-dirty-ignored-canary") {
        0
    } else {
        written
    };
    if region.paged.is_none() {
        return;
    }
    let (part, mut next) = (written_part(pages), off);
    while let Some(i) = region.pages.next(Mark::Resident, next).filter(|&i| i < end) {
        if (written >> ((i - off) / part)) & 1 != 0 {
            region.pages.put(Mark::Dirty, i, true);
        }
        next = i + 1;
    }
}

/// The write half of a mapping goes: the pages `written` names (bit `i` is the window's part `i`) are marked and the record stops allowing stores.
pub(super) fn drop_write_locked(region: &mut MemObj, hi: usize, written: u64) {
    if !cfg!(feature = "contain-dirty-skipped-canary") {
        let h = &region.holders[hi];
        if h.map_write && h.map_va != 0 && !cfg!(feature = "file-holder-end-no-dirty-canary") {
            mark_window_locked(region, h.map_off, h.map_pages, written);
        }
    }
    region.holders[hi].map_write = false;
}

/// The record of a holder that maps page `idx` in `root`, at `at` when that is known: a file may be mapped there twice, with different access.
fn holder_maps(o: &MemObj, root: usize, idx: usize, at: Option<usize>) -> Option<&MemHolder> {
    o.holders.iter().find(|h| h.is_mapped() && h.root() == root && h.maps_page(idx) && at.is_none_or(|at| h.books_at(idx, at)))
}

/// Does `h` let a store reach page `idx`? Not while the table is contained and the object is a file's.
fn may_store(o: &MemObj, contained: bool, h: &MemHolder, idx: usize) -> bool {
    cfg!(feature = "swap-access-unchecked-canary")
        || (h.map_write && o.perms == MemPerms::ReadWrite && !o.pages.has(Mark::Cow, idx) && !(contained && o.paged.is_some() && !cfg!(feature = "contain-store-allowed-canary")))
}

/// A shared leaf (a file's page or a shared object's) for page `idx` of `r` at `at` in `root`: the holder's record decides, never the frame alone.
/// `publish` (the leaf's CAS) runs under the same `MEMOBJS` section as the check, so a revoke
/// ends before it (no leaf) or after it (finds the leaf and unmaps it). `None`: no holder maps
/// the page, nothing published. `Some(false)`: the frame moved, the leaf is not the one the record
/// grants now (a write leaf after containment began, a read leaf for a store after it ended: `asked`
/// is what the fault wanted, `write` what the leaf allows) or `publish` lost; the fault looks again.
pub fn memobj_publish_leaf_ref(r: u32, root: usize, idx: usize, at: usize, frame: usize, asked: bool, write: bool, publish: impl FnOnce() -> bool) -> Option<bool> {
    publish_leaf(r, (root, Some(at)), idx, frame, asked, write, publish)
}

/// [`memobj_publish_leaf_ref`] for a shared object's page, whose one mapping in a space is at one address: a fault that
/// looked at `at` before a revoke publishes nothing there once the object is mapped again elsewhere.
/// Canary `loan-publish-any-address-canary`: the record of any address in the space will do.
pub fn memobj_publish_shared_leaf_ref(r: u32, root: usize, idx: usize, at: usize, frame: usize, write: bool, publish: impl FnOnce() -> bool) -> Option<bool> {
    let at = Some(at).filter(|_| !cfg!(feature = "loan-publish-any-address-canary"));
    publish_leaf(r, (root, at), idx, frame, write, write, publish)
}

fn publish_leaf(r: u32, (root, at): (usize, Option<usize>), idx: usize, frame: usize, asked: bool, write: bool, publish: impl FnOnce() -> bool) -> Option<bool> {
    let regions = MEMOBJS.lock();
    let o = &regions[live_index(&regions, r).ok()?];
    let Some(h) = holder_maps(o, root, idx, at).filter(|_| idx < o.page_count) else {
        return if cfg!(feature = "file-leaf-holder-ignored-canary") { Some(o.frame(idx) == Some(frame) && publish()) } else { None };
    };
    let fits = o.frame(idx) == Some(frame) && write == ((asked || cfg!(feature = "contain-asked-ignored-canary")) && may_store(o, regions.contained, h, idx));
    if cfg!(feature = "file-leaf-unlocked-canary") {
        drop(regions);
    }
    Some(fits && publish())
}

/// The frame of a Paged page for a shared file fault at `at` in `root`, which installs the leaf at once,
/// and whether the leaf may be written: the fault wants `write` and the holder's record allows it.
/// Drops leave the frame alone until [`memobj_install_done_ref`], so the leaf never names a frame
/// freed between the lookup and the install. The page is read in only while a holder maps it (`Closed` otherwise).
pub fn memobj_paged_frame_mapped_ref(r: u32, root: usize, idx: usize, at: usize, write: bool) -> Result<(usize, bool), PagedError> {
    // Nothing is read ahead past what the holder maps.
    let (grant, end) = {
        let regions = MEMOBJS.lock();
        let i = paged_slot(&regions, r)?;
        let o = &regions[i];
        match holder_maps(o, root, idx, Some(at)).filter(|_| idx < o.page_count) {
            Some(h) => (write && may_store(o, regions.contained, h, idx), h.map_off + h.map_pages),
            None if cfg!(feature = "file-fill-unmapped-canary") => (false, idx + 1),
            None => return Err(MemObjError::Closed.into()),
        }
    };
    paged_frame(r, idx, end, grant, true).map(|f| (f, grant))
}
