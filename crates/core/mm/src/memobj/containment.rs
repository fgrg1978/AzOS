// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The pass that brings the writable shared file mappings down and back with the degrade level.

use super::*;
use super::holder::drop_write_locked;

/// Clear every leaf of the window of `h` over the pages of `of` (one that is not resident has no leaf), shooting nothing down: what the shootdown must cover and which pages of the window the leaves read as written (bit `k` is part `k`, [`written_part`]),
/// or `None` for a translation the clear may not touch. Without the hooks nothing is read, so every page counts as written.
fn clear_window(h: &MemHolder, of: &PageMap, pages: usize) -> Option<(Shot, u64)> {
    let (Some(clear), Some(space)) = (LEAF_CLEAR_HOOK.get(), h.map_space) else { return Some((None, u64::MAX)) };
    let page = PAGE_BYTES;
    let mut span: Option<(usize, usize)> = None;
    let mut written = 0u64;
    let mut next = h.map_off;
    while let Some(i) = of.next(Mark::Resident, next).filter(|&i| i < h.map_off + pages) {
        let (k, at) = (i - h.map_off, h.va_of(i));
        next = i + 1;
        match clear(space.root(), at) {
            LeafClear::Absent => {}
            LeafClear::Cleared { va, pages: cleared, written: bits } => {
                let (lo, hi) = span.unwrap_or((va, va));
                span = Some((lo.min(va), hi.max(va + cleared * page)));
                if (bits >> ((at - va) / page).min(63)) & 1 != 0 {
                    written |= 1u64 << (k / written_part(h.map_pages));
                }
            }
            LeafClear::Refused => return None,
        }
    }
    Some((span.map(|(lo, hi)| (space, lo, (hi - lo) / page)), written))
}

/// Writable shared file mappings stop writing (`on`) or may write again, and the leaves that no longer fit go.
/// One object per hold: the leaves go in the first, the shootdown runs with no lock, and the dirty pages are
/// marked in a second hold, after every store through the old leaves has ended. `memobj_paged_writeback_ref`
/// goes on writing what the cache holds.
pub fn memobj_contain_writable_shared(on: bool) {
    MEMOBJS.lock().contained = on;
    for i in 0..slots() {
        if on { contain_object(i) } else { release_object(i) }
    }
}

fn contain_object(i: usize) {
    let mut taken: [Option<(u32, usize, usize)>; MAX_MEMOBJ_HOLDERS] = [None; MAX_MEMOBJ_HOLDERS];
    let mut written = [0u64; MAX_MEMOBJ_HOLDERS];
    let mut shots: [Shot; MAX_MEMOBJ_HOLDERS] = [None; MAX_MEMOBJ_HOLDERS];
    // To the second hold: a mapping that ends before it finds the leaves gone, and what they had written is known here alone.
    let _owed = Owed::begin();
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
            match clear_window(&h, &o.pages, h.map_pages.min(o.page_count.saturating_sub(h.map_off))) {
                Some((shot, bits)) => {
                    taken[hi] = Some((h.key, h.map_va, h.root()));
                    shots[hi] = shot;
                    written[hi] = bits;
                    if cfg!(feature = "contain-dirty-before-shootdown-canary") {
                        drop_write_locked(o, hi, u64::MAX);
                    }
                }
                None => {
                    let bits = unmap_range_written(h.root(), h.map_va, h.map_pages);
                    drop_write_locked(o, hi, bits);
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
            drop_write_locked(o, hi, written[hi]);
        }
    }
}

fn release_object(i: usize) {
    let mut shots: [Shot; MAX_MEMOBJ_HOLDERS] = [None; MAX_MEMOBJ_HOLDERS];
    let _owed = Owed::begin();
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
            match clear_window(&h, &o.pages, h.map_pages.min(o.page_count.saturating_sub(h.map_off))) {
                Some((shot, _)) => shots[hi] = shot,
                None => unmap_range(h.root(), h.map_va, h.map_pages),
            }
        }
    }
    shoot_down(&shots);
}
