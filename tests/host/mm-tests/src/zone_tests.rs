// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A frame that held a type never comes back as another.
//!
//! Canary `zone-share-canary` (pmm.rs `zone_free`, also each frame of a run): a freed zoned frame loses its tag and goes to the buddy lists, so the cross-type rows and the run row go red. Rows that only use one zone stay green.

use super::{addr::PhysAddr, frame::*, pmm, zone::*};
use azos_arch::mmu::PAGE_SIZE;
use azos_common::error::KernelError;

const MEGA: usize = 2 * 1024 * 1024;
/// The ring zone's share of it holds the largest ring's run.
const PAGES: usize = 8192;
const SIZE: usize = PAGES * PAGE_SIZE;

fn serial() -> std::sync::MutexGuard<'static, ()> {
    super::PMM_SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn arena_base() -> usize {
    use std::sync::OnceLock;
    static BASE: OnceLock<usize> = OnceLock::new();
    *BASE.get_or_init(|| {
        let raw = vec![0u8; SIZE + MEGA].leak();
        (raw.as_ptr() as usize + MEGA - 1) & !(MEGA - 1)
    })
}

fn init() {
    let base = arena_base();
    assert!(pmm::init(base, SIZE, base));
}

fn take(z: Zone) -> PhysAddr { pmm::alloc_page_zone(z).expect("the arena has free frames") }

fn drain_general() -> Vec<usize> {
    let mut v = Vec::new();
    while let Ok(p) = pmm::alloc_page() { v.push(p.as_usize()); }
    v
}

/// The row the canary turns red: a page-table frame, freed, is not among
/// every general page the allocator can still give.
#[test]
fn a_freed_page_table_frame_is_never_handed_out_as_a_general_page() {
    let _g = serial();
    init();
    let free0 = pmm::free_pages();
    let pt = take(Zone::PageTable);
    pmm::try_free_page(pt).expect("a zoned frame frees");
    assert_eq!(pmm::free_pages(), free0, "the frame is free, counted by its zone");
    let all = drain_general();
    assert!(!all.contains(&pt.as_usize()), "the freed page-table frame came back as a data page");
    assert_eq!(all.len(), free0 - 1, "every other free frame was given");
}

#[test]
fn a_freed_zoned_frame_stays_tagged_and_on_its_zone_list() {
    let _g = serial();
    init();
    let pt = take(Zone::PageTable);
    assert_eq!(pmm::frame_zone(pt.as_usize()), Some(Zone::PageTable));
    assert_eq!(pmm::zone_pages(Zone::PageTable), (0, 1));
    pmm::try_free_page(pt).unwrap();
    assert_eq!(pmm::frame_zone(pt.as_usize()), Some(Zone::PageTable), "the tag survives the free");
    assert_eq!(pmm::frame_state(pt.as_usize()), Some(F_CACHED), "free, in nobody's buddy list");
    assert_eq!(pmm::zone_pages(Zone::PageTable), (1, 1));
}

#[test]
fn a_zone_takes_its_own_frame_back_zeroed() {
    let _g = serial();
    init();
    let a = take(Zone::Ring);
    unsafe { core::ptr::write_bytes(a.as_usize() as *mut u8, 0xaa, PAGE_SIZE) };
    pmm::try_free_page(a).unwrap();
    let b = take(Zone::Ring);
    assert_eq!(a, b, "the zone's own frame is what its next allocation gets");
    let page = unsafe { core::slice::from_raw_parts(b.as_usize() as *const u8, PAGE_SIZE) };
    assert!(page.iter().all(|&x| x == 0), "a reused zoned frame is zeroed");
    assert_eq!(pmm::frame_state(b.as_usize()), Some(F_ALLOCATED));
    assert_eq!(pmm::zone_pages(Zone::Ring), (0, 1), "reuse is not growth");
}

#[test]
fn a_frame_never_moves_from_one_zone_to_another() {
    let _g = serial();
    init();
    let pt = take(Zone::PageTable);
    pmm::try_free_page(pt).unwrap();
    let ring = take(Zone::Ring);
    assert_ne!(ring, pt, "a ring got a freed page-table frame");
    pmm::try_free_page(ring).unwrap();
    assert_eq!(take(Zone::PageTable), pt);
    assert_eq!(take(Zone::Ring), ring);
}

#[test]
fn a_zone_serves_its_free_frame_while_the_general_pool_is_dry() {
    let _g = serial();
    init();
    let pt = take(Zone::PageTable);
    pmm::try_free_page(pt).unwrap();
    let all = drain_general();
    assert_eq!(pmm::alloc_page(), Err(KernelError::OutOfMemory));
    assert_eq!(pmm::alloc_page_zone(Zone::Ring), Err(KernelError::OutOfMemory), "no frame of its own, none in the buddy lists");
    assert_eq!(take(Zone::PageTable), pt);
    for p in all { pmm::try_free_page(PhysAddr::new(p)).unwrap(); }
}

#[test]
fn zone_exhaustion_is_a_refusal_and_frees_make_room() {
    let _g = serial();
    init();
    let free0 = pmm::free_pages();
    let mut held = Vec::new();
    while let Ok(p) = pmm::alloc_page_zone(Zone::PageTable) { held.push(p); }
    let own = held.len();
    assert_eq!(own + drain_general().len(), free0);
    assert_eq!(pmm::zone_pages(Zone::PageTable), (0, own), "a refused allocation grew nothing");
    assert_eq!(pmm::alloc_page_zone(Zone::Ring), Err(KernelError::OutOfMemory), "no frame is left to grow by");
    assert_eq!(pmm::zone_pages(Zone::Ring), (0, 0), "a failed allocation grew nothing");
    for p in held.drain(..) { pmm::try_free_page(p).unwrap(); }
    assert_eq!(pmm::zone_pages(Zone::PageTable), (own, own));
    assert_eq!(pmm::free_pages(), own, "the zone's free frames are free, not leaked");
    assert!(own >= azos_limits::PMM_PCP_BATCH as usize && pmm::at_floor(), "and the machine has none to give");
    assert_eq!(pmm::alloc_page(), Err(KernelError::OutOfMemory), "yet general allocation cannot take them");
    assert!(pmm::alloc_page_zone(Zone::PageTable).is_ok(), "the zone can");
}

/// With `PMM_ZONE_MAX_PAGES` at its default 0 a zone stops at its share of the RAM, and the rest of the RAM is still the others'.
#[test]
fn idle_zone_stops_at_share() {
    let _g = serial();
    for (z, percent) in [(Zone::PageTable, azos_limits::PMM_ZONE_PAGE_TABLE_PCT), (Zone::Ring, azos_limits::PMM_ZONE_RING_PCT)] {
        init();
        let share = match azos_limits::PMM_ZONE_MAX_PAGES as usize {
            0 => PAGES * percent as usize / 100,
            n => n,
        };
        assert_eq!(pmm::zone_bound(z), share);
        let mut held = Vec::new();
        while let Ok(p) = pmm::alloc_page_zone(z) { held.push(p); }
        assert_eq!(held.len(), share, "{z:?}");
        for p in held { pmm::try_free_page(p).unwrap(); }
        assert_eq!(pmm::zone_pages(z), (share, share), "{z:?}: idle, and counted");
        let (start, end) = pmm::descriptor_span();
        assert_eq!(drain_general().len(), PAGES - (end - start) / PAGE_SIZE - share, "{z:?}: the rest is the general pool's");
        assert!(pmm::alloc_run_zone(z, 2).is_ok(), "{z:?}: at the bound a pooled run still serves");
    }
}

/// A run that would pass the bound is refused whole, and leaves the zone room for the ring that fits.
#[test]
fn run_past_share_refused() {
    let _g = serial();
    init();
    let share = pmm::zone_bound(Zone::Ring);
    let half = pmm::alloc_run_zone(Zone::Ring, share / 2).expect("a run under the share");
    let left = share - share / 2;
    assert_eq!(pmm::alloc_run_zone(Zone::Ring, left + 1), Err(KernelError::OutOfMemory));
    assert_eq!(pmm::zone_pages(Zone::Ring), (0, share / 2), "the refused run is not counted");
    assert!(pmm::alloc_run_zone(Zone::Ring, left).is_ok(), "up to the bound");
    give_back(half, share / 2);
}

#[test]
fn bound_never_overflows_or_vanishes() {
    let percent = azos_limits::PMM_ZONE_PAGE_TABLE_PCT as usize;
    assert_eq!(bound(Zone::PageTable, 1000, 0), 10 * percent);
    assert_eq!(bound(Zone::PageTable, 0, 0), 1, "0 would be no bound");
    assert!(bound(Zone::PageTable, usize::MAX, 0) >= usize::MAX / 100 * percent);
    assert_eq!(bound(Zone::Ring, 1000, 7), 7, "a number the build gives is taken as it is");
}

#[test]
fn a_zoned_frame_cannot_be_freed_twice() {
    let _g = serial();
    init();
    let a = take(Zone::PageTable);
    pmm::try_free_page(a).unwrap();
    assert_eq!(pmm::try_free_page(a), Err(KernelError::DoubleFree));
    assert_eq!(pmm::zone_pages(Zone::PageTable), (1, 1));
}

#[test]
fn init_forgets_the_zones() {
    let _g = serial();
    init();
    let a = take(Zone::Ring);
    pmm::try_free_page(a).unwrap();
    init();
    assert_eq!(pmm::zone_pages(Zone::Ring), (0, 0));
    assert_eq!(pmm::frame_zone(a.as_usize()), None);
}

/// Frames of a one-page ring, two frames, the first sized ring and the largest ring.
fn ring_runs() -> [usize; 4] {
    use azos_abi::io_ring::{Geometry, SQ_SIZE, SQ_SIZE_LIMIT};
    let pages = |sq| Geometry::sized(sq, PAGE_SIZE as u32).expect("a ring size").map_len as usize / PAGE_SIZE;
    [pages(SQ_SIZE), 2, pages(SQ_SIZE * 2), pages(SQ_SIZE_LIMIT)]
}

fn give_back(a: PhysAddr, n: usize) {
    if n == 1 { pmm::try_free_page(a).unwrap() } else { pmm::try_free_run(a, n).unwrap() }
}

/// The run rows the canary turns red: a freed ring run of any size stays tagged, is none of the
/// general pages the allocator can still give, and only its zone takes it back, zeroed.
///
/// **Mutant.** Drop the `tag_frame` loop of `alloc_run_zone`: the run is never the zone's.
#[test]
fn ring_run_stays_in_zone() {
    let _g = serial();
    for n in ring_runs() {
        assert!(n < PAGES, "the arena holds a {n}-frame ring");
        init();
        let free0 = pmm::free_pages();
        let run = pmm::alloc_run_zone(Zone::Ring, n).expect("the arena has the run");
        let (lo, hi) = (run.as_usize(), run.as_usize() + n * PAGE_SIZE);
        assert!((lo..hi).step_by(PAGE_SIZE).all(|p| pmm::frame_zone(p) == Some(Zone::Ring)), "{n}: every frame tagged");
        unsafe { core::ptr::write_bytes(lo as *mut u8, 0xaa, n * PAGE_SIZE) };
        give_back(run, n);
        assert_eq!(pmm::free_pages(), free0, "{n}: the run is free, counted by its zone");
        assert_eq!(pmm::zone_pages(Zone::Ring), (n, n), "{n}: pooled whole");
        let all = drain_general();
        assert!(all.iter().all(|&p| p < lo || p >= hi), "{n}: a freed ring frame came back as a data page");
        assert_eq!(all.len(), free0 - n, "{n}: every other free frame was given");
        let again = pmm::alloc_run_zone(Zone::Ring, n).expect("the zone serves its run while the general pool is dry");
        assert_eq!(again, run, "{n}");
        let bytes = unsafe { core::slice::from_raw_parts(lo as *const u8, n * PAGE_SIZE) };
        assert!(bytes.iter().all(|&x| x == 0), "{n}: a reused run is zeroed");
        assert_eq!(pmm::zone_pages(Zone::Ring), (0, n), "{n}: reuse is not growth");
        assert_eq!(pmm::alloc_run_zone(Zone::PageTable, 1), Err(KernelError::OutOfMemory), "{n}: no other zone takes it");
        for p in all { pmm::try_free_page(PhysAddr::new(p)).unwrap(); }
    }
}

/// Rings of 3, 2 and 3 pages, each freed before the next: the live ring never passes 3 pages, nor does the zone.
#[test]
fn ring_loop_reuses_frames() {
    let _g = serial();
    init();
    for round in 0..100 {
        for n in [3, 2, 3] {
            let run = pmm::alloc_run_zone(Zone::Ring, n).expect("the arena has the run");
            give_back(run, n);
            assert_eq!(pmm::zone_pages(Zone::Ring), (3, 3), "round {round}, {n} pages");
        }
    }
}

/// The frames of a freed largest ring, taken as small rings and freed in any order, hold the largest ring again.
#[test]
fn largest_ring_fits_after_fragments() {
    let _g = serial();
    let largest = ring_runs()[3];
    for order in ["forward", "backward", "odd ones last"] {
        init();
        let whole = pmm::alloc_run_zone(Zone::Ring, largest).expect("the arena has the run");
        give_back(whole, largest);
        let mut parts = Vec::new();
        let mut left = largest;
        for n in [1usize, 3, 5, 2].into_iter().cycle() {
            if left == 0 { break; }
            let n = n.min(left);
            parts.push((pmm::alloc_run_zone(Zone::Ring, n).expect("a pooled run holds it"), n));
            left -= n;
        }
        assert_eq!(pmm::zone_pages(Zone::Ring), (0, largest), "{order}: the small rings came from the pool");
        match order {
            "backward" => parts.reverse(),
            "odd ones last" => {
                let (even, odd): (Vec<_>, Vec<_>) = parts.iter().enumerate().partition(|(i, _)| i % 2 == 0);
                parts = even.into_iter().chain(odd).map(|(_, &p)| p).collect();
            }
            _ => {}
        }
        for (a, n) in parts { give_back(a, n); }
        assert_eq!(pmm::alloc_run_zone(Zone::Ring, largest), Ok(whole), "{order}");
        assert_eq!(pmm::zone_pages(Zone::Ring), (0, largest), "{order}: reuse is not growth");
    }
}

/// Longest run of free frames of the ring zone, read from the frame table and not from the zone's lists.
fn longest_free_ring_run() -> usize {
    let (base, bytes) = pmm::managed_range();
    let (mut run, mut best) = (0, 0);
    for p in (base..base + bytes).step_by(PAGE_SIZE) {
        let free = pmm::frame_state(p) == Some(F_CACHED) && pmm::frame_zone(p) == Some(Zone::Ring);
        run = if free { run + 1 } else { 0 };
        best = best.max(run);
    }
    best
}

/// Over a random mix of rings with at most 128 frames live, every growth is one no free run of the zone could have served.
#[test]
fn zone_grows_only_without_fit() {
    let _g = serial();
    init();
    let (mut live, mut held, mut word) = (Vec::new(), 0usize, 1u64);
    for step in 0..4000 {
        word = word.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let pick = (word >> 33) as usize;
        let n = [1usize, 2, 3, 5, 9, 17][pick % 6];
        if held + n <= 128 {
            let (fits, before) = (longest_free_ring_run() >= n, pmm::zone_pages(Zone::Ring).1);
            live.push((pmm::alloc_run_zone(Zone::Ring, n).expect("the arena has the run"), n));
            held += n;
            let grew = pmm::zone_pages(Zone::Ring).1 != before;
            assert!(!(grew && fits), "step {step}: grew by {n} with a free run that holds them");
        } else {
            let (a, n) = live.swap_remove((pick >> 8) % live.len());
            give_back(a, n);
            held -= n;
        }
    }
    for (a, n) in live { give_back(a, n); }
    let (pooled, total) = pmm::zone_pages(Zone::Ring);
    assert_eq!(pooled, total, "an idle zone holds every frame it owns");
}

/// A neighbour that is claimed by a free on its way to the list, or pooled in another zone, is not joined.
#[test]
fn only_pooled_neighbours_join() {
    use core::sync::atomic::Ordering::Relaxed;
    let t = table(8);
    let mut l = ZoneList::new();
    t.at(2).flags.store(F_CACHED, Relaxed);
    l.push_run(&t, 0, 2);
    assert_eq!((l.pooled(), l.take_run(&t, 3)), (2, None), "frame 2 is not in the list yet");
    l.push_run(&t, 2, 1);
    assert_eq!(l.take_run(&t, 3), Some(t.pfn(0)));

    let mut other = ZoneList::new();
    t.at(6).zone.store(Zone::PageTable.tag(), Relaxed);
    other.push_run(&t, 6, 1);
    for i in 4..6 { t.at(i).zone.store(Zone::Ring.tag(), Relaxed); }
    l.push_run(&t, 4, 2);
    assert_eq!(l.take_run(&t, 3), None, "frame 6 is another zone's");
    assert_eq!(other.take_run(&t, 1), Some(t.pfn(6)));
}

#[test]
#[should_panic(expected = "corrupt run list")]
fn corrupt_run_link_panics() {
    let t = table(8);
    let mut l = ZoneList::new();
    l.push_run(&t, 0, 1);
    l.push_run(&t, 4, 1);
    t.at(0).prev.store(6, core::sync::atomic::Ordering::Relaxed);
    l.take_run(&t, 1);
}

#[test]
/// A pooled run is cut to the smallest fit and the rest stays pooled.
fn pooled_run_cut_to_fit() {
    let t = table(16);
    let mut l = ZoneList::new();
    l.push_run(&t, 0, 5);
    l.push_run(&t, 8, 3);
    assert_eq!(l.pooled(), 8);
    assert_eq!(l.take_run(&t, 2), Some(t.pfn(8)), "the smallest run that fits");
    assert_eq!(l.pooled(), 6);
    assert_eq!(l.take_run(&t, 6), None, "runs that do not touch stay apart");
    assert_eq!(l.take_run(&t, 1), Some(t.pfn(10)), "the one frame left of the cut");
    assert_eq!(l.take_run(&t, 5), Some(t.pfn(0)));
    assert_eq!((l.pooled(), l.take_run(&t, 1)), (0, None));
    assert_eq!(t.at(4).flags.load(core::sync::atomic::Ordering::Relaxed), F_ALLOCATED);
    assert!(l.grow_by(4, 4) && !l.grow_by(1, 4), "growth by a run is all or none");
    l.ungrow_by(4);
    assert_eq!(l.total(), 0);
}

fn table(n: usize) -> FrameTable {
    let descs: &'static mut [FrameDesc] =
        Vec::from_iter((0..n).map(|_| FrameDesc::new(F_ALLOCATED))).leak();
    unsafe { FrameTable::new(descs.as_ptr(), Pfn(0), n) }
}

#[test]
fn a_bounded_zone_refuses_growth_and_still_reuses() {
    let t = table(8);
    let mut l = ZoneList::new();
    assert!(l.grow(2));
    assert!(l.grow(2));
    assert!(!l.grow(2), "third frame over a bound of 2");
    assert_eq!(l.total(), 2);
    l.ungrow();
    assert!(l.grow(2), "the place a failed allocation gave back");
    t.at(3).flags.store(F_CACHED, core::sync::atomic::Ordering::Relaxed);
    l.push_run(&t, 3, 1);
    assert_eq!(l.pooled(), 1);
    assert_eq!(l.take_run(&t, 1), Some(t.pfn(3)), "reuse needs no room");
    assert_eq!(l.total(), 2, "reuse is not growth");
    assert_eq!(l.take_run(&t, 1), None);
    assert!(l.grow(0) && l.grow(0) && l.grow(0), "0 is no bound");
}

#[test]
fn zone_tags_round_trip_and_zero_is_no_zone() {
    for z in Zone::ALL { assert_eq!(Zone::of_tag(z.tag()), Some(z)); assert_eq!(Zone::ALL[z.index()], z); }
    assert_eq!(Zone::of_tag(0), None);
    assert_eq!(Zone::of_tag(ZONES as u32 + 1), None);
}
