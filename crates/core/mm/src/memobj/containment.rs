// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The pass that brings the writable shared file mappings down and back with the degrade level.

use super::*;
use super::holder::drop_write_locked;

/// Clear every leaf of the window of `h`, shooting nothing down: what the shootdown must cover,
/// or `None` for a translation the clear may not touch.
fn clear_window(h: &MemHolder, pages: usize) -> Option<Shot> {
    let (Some(clear), Some(space)) = (LEAF_CLEAR_HOOK.get(), h.map_space) else { return Some(None) };
    let page = PAGE_BYTES;
    let mut span: Option<(usize, usize)> = None;
    for k in 0..pages {
        match clear(space.root(), h.map_va + k * page) {
            LeafClear::Absent => {}
            LeafClear::Cleared { va, pages } => {
                let (lo, hi) = span.unwrap_or((va, va));
                span = Some((lo.min(va), hi.max(va + pages * page)));
            }
            LeafClear::Refused => return None,
        }
    }
    Some(span.map(|(lo, hi)| (space, lo, (hi - lo) / page)))
}

/// Writable shared file mappings stop writing (`on`) or may write again, and the leaves that no longer fit go.
/// One object per hold: the leaves go in the first, the shootdown runs with no lock, and the dirty pages are
/// marked in a second hold, after every store through the old leaves has ended. `memobj_paged_writeback_ref`
/// goes on writing what the cache holds.
pub fn memobj_contain_writable_shared(on: bool) {
    MEMOBJS.lock().contained = on;
    for i in 0..MAX_MEMOBJS {
        if on { contain_object(i) } else { release_object(i) }
    }
}

fn contain_object(i: usize) {
    let mut taken: [Option<(u32, usize, usize)>; MAX_MEMOBJ_HOLDERS] = [None; MAX_MEMOBJ_HOLDERS];
    let mut shots: [Shot; MAX_MEMOBJ_HOLDERS] = [None; MAX_MEMOBJ_HOLDERS];
    let ident = {
        let mut regions = MEMOBJS.lock();
        let o = &mut regions[i];
        if !o.active || o.paged.is_none() {
            return;
        }
        for hi in 0..MAX_MEMOBJ_HOLDERS {
            let h = o.holders[hi];
            if !h.is_mapped() || !h.map_write || cfg!(feature = "contain-holder-skipped-canary") {
                continue;
            }
            match clear_window(&h, h.map_pages.min(o.page_count.saturating_sub(h.map_off))) {
                Some(shot) => {
                    taken[hi] = Some((h.key, h.map_va, h.root()));
                    shots[hi] = shot;
                    if cfg!(feature = "contain-dirty-before-shootdown-canary") {
                        drop_write_locked(o, hi);
                    }
                }
                None => {
                    unmap_range(h.root(), h.map_va, h.map_pages);
                    drop_write_locked(o, hi);
                }
            }
        }
        o.ident
    };
    if !cfg!(feature = "contain-shootdown-skipped-canary") {
        shoot_down(&shots);
    }
    if taken.iter().all(Option::is_none) {
        return;
    }
    let mut regions = MEMOBJS.lock();
    let o = &mut regions[i];
    if !o.active || o.ident != ident {
        return;
    }
    for (hi, seen) in taken.iter().enumerate() {
        let Some((key, va, root)) = *seen else { continue };
        let h = &o.holders[hi];
        if h.refs > 0 && h.key == key && h.map_va == va && h.root() == root && h.map_write {
            drop_write_locked(o, hi);
        }
    }
}

fn release_object(i: usize) {
    let mut shots: [Shot; MAX_MEMOBJ_HOLDERS] = [None; MAX_MEMOBJ_HOLDERS];
    {
        let mut regions = MEMOBJS.lock();
        if regions.contained {
            return;
        }
        let o = &mut regions[i];
        if !o.active || o.paged.is_none() {
            return;
        }
        for hi in 0..MAX_MEMOBJ_HOLDERS {
            let h = o.holders[hi];
            if !h.is_mapped() || h.map_write || !h.map_max_write {
                continue;
            }
            o.holders[hi].map_write = true;
            match clear_window(&h, h.map_pages.min(o.page_count.saturating_sub(h.map_off))) {
                Some(shot) => shots[hi] = shot,
                None => unmap_range(h.root(), h.map_va, h.map_pages),
            }
        }
    }
    shoot_down(&shots);
}
