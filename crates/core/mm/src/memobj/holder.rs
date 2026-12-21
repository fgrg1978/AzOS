// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The record of a holder's mapping: who may still reach a page through it, and how it ends.

use super::*;

pub(super) fn note_mapping_locked(region: &mut MemObj, key: u32, space: SpaceRef, va: usize, off: usize, pages: usize, access: MapAccess) -> bool {
    // `mapped_word_locked` forms an atomic at `va`.
    if va % azos_arch::PAGE_SIZE != 0 || off.checked_add(pages).is_none_or(|end| end > region.page_count) {
        return false;
    }
    for i in 0..MAX_MEMOBJ_HOLDERS {
        let h = &mut region.holders[i];
        if h.refs > 0 && h.key == key {
            if h.map_va != 0 {
                return false; // already mapped — see memobj_has_mapping()
            }
            h.map_va = va;
            h.map_pages = pages;
            h.map_off = off;
            h.map_space = Some(space);
            h.map_write = access.write;
            h.map_max_write = access.max_write;
            h.building = false;
            return true;
        }
    }
    false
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

/// [`take_mapping_locked`] with the page-table root the mapping lives in.
pub(super) fn take_mapping_root_locked(region: &mut MemObj, key: u32) -> Option<(usize, usize, usize)> {
    for i in 0..MAX_MEMOBJ_HOLDERS {
        if region.holders[i].refs > 0 && region.holders[i].key == key && region.holders[i].map_va != 0 {
            end_write_mapping_locked(region, i);
            let h = &mut region.holders[i];
            let out = (h.root(), h.map_va, h.map_pages);
            h.clear_mapping();
            return Some(out);
        }
    }
    None
}

/// Mark dirty every resident page of a writable holder's window, before its record goes: a flush in flight copied the page earlier, and a store after that copy would otherwise reach neither the flusher nor the reclaim.
/// Sound only when no store through the holder can follow: its unmap and shootdown run in this same `MEMOBJS` section,
/// the shootdown of its cleared leaves has returned, the leaves are already gone (munmap), or its space has ended.
pub(super) fn end_write_mapping_locked(region: &mut MemObj, hi: usize) {
    let h = &region.holders[hi];
    if !h.map_write || h.map_va == 0 || cfg!(feature = "file-holder-end-no-dirty-canary") {
        return;
    }
    let (off, end) = (h.map_off, (h.map_off + h.map_pages).min(region.page_count));
    let resident = (off..end).filter(|&i| region.frame(i).is_some()).fold(0u64, |m, i| m | 1u64 << i);
    if let Some(st) = region.paged.as_mut() {
        st.dirty |= resident;
    }
}

/// The write half of a mapping goes: its dirty pages are marked and the record stops allowing stores.
pub(super) fn drop_write_locked(region: &mut MemObj, hi: usize) {
    if !cfg!(feature = "contain-dirty-skipped-canary") {
        end_write_mapping_locked(region, hi);
    }
    region.holders[hi].map_write = false;
}

/// The record of a holder that maps page `idx` in `root`.
fn holder_maps(o: &MemObj, root: usize, idx: usize) -> Option<&MemHolder> {
    o.holders.iter().find(|h| h.is_mapped() && h.root() == root && h.maps_page(idx))
}

/// Does `h` let a store reach page `idx`? Not while the table is contained and the object is a file's.
fn may_store(o: &MemObj, contained: bool, h: &MemHolder, idx: usize) -> bool {
    cfg!(feature = "swap-access-unchecked-canary")
        || (h.map_write && o.perms == MemPerms::ReadWrite && o.cow_shared & page_bit(idx) == 0 && !(contained && o.paged.is_some() && !cfg!(feature = "contain-store-allowed-canary")))
}

/// A shared leaf (a file's page or a shared object's) for page `idx` of `r` in `root`: the holder's record decides, never the frame alone.
/// `publish` (the leaf's CAS) runs under the same `MEMOBJS` section as the check, so a revoke
/// ends before it (no leaf) or after it (finds the leaf and unmaps it). `None`: no holder maps
/// the page, nothing published. `Some(false)`: the frame moved, the leaf is not the one the record
/// grants now (a write leaf after containment began, a read leaf for a store after it ended: `asked`
/// is what the fault wanted, `write` what the leaf allows) or `publish` lost; the fault looks again.
pub fn memobj_publish_leaf_ref(r: u32, root: usize, idx: usize, frame: usize, asked: bool, write: bool, publish: impl FnOnce() -> bool) -> Option<bool> {
    let regions = MEMOBJS.lock();
    let o = &regions[live_index(&regions, r).ok()?];
    let Some(h) = holder_maps(o, root, idx).filter(|_| idx < o.page_count) else {
        return if cfg!(feature = "file-leaf-holder-ignored-canary") { Some(o.frame(idx) == Some(frame) && publish()) } else { None };
    };
    let fits = o.frame(idx) == Some(frame) && write == ((asked || cfg!(feature = "contain-asked-ignored-canary")) && may_store(o, regions.contained, h, idx));
    if cfg!(feature = "file-leaf-unlocked-canary") {
        drop(regions);
    }
    Some(fits && publish())
}

/// The frame of a Paged page for a shared file fault of `root`, which installs the leaf at once,
/// and whether the leaf may be written: the fault wants `write` and the holder's record allows it.
/// Drops leave the frame alone until [`memobj_install_done_ref`], so the leaf never names a frame
/// freed between the lookup and the install. The page is read in only while a holder maps it (`Closed` otherwise).
pub fn memobj_paged_frame_mapped_ref(r: u32, root: usize, idx: usize, write: bool) -> Result<(usize, bool), PagedError> {
    let grant = {
        let regions = MEMOBJS.lock();
        let i = paged_slot(&regions, r)?;
        let o = &regions[i];
        match holder_maps(o, root, idx).filter(|_| idx < o.page_count) {
            Some(h) => write && may_store(o, regions.contained, h, idx),
            None if cfg!(feature = "file-fill-unmapped-canary") => false,
            None => return Err(MemObjError::Closed.into()),
        }
    };
    paged_frame(r, idx, grant, true).map(|f| (f, grant))
}
