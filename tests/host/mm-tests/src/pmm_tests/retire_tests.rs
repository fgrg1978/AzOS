// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A retired frame never comes back; a retirement names its holder; retirements stop at the cap; the scrub reads each frame once per period and retires an immutable frame that changed.

use super::{first_free, init, serial, PAGES, PAGE_SIZE};
use crate::{
    addr::PhysAddr,
    frame::{F_RESERVED, F_RETIRED},
    pmm,
    retire::{self, Cause, Retired},
    scrub,
};

fn fresh() {
    init(4);
    retire::__reset_for_tests();
    scrub::__reset_for_tests();
}

/// Every page the allocator still gives, then given back.
fn drain() -> Vec<PhysAddr> {
    let mut got = Vec::new();
    while let Ok(p) = pmm::alloc_page() {
        got.push(p);
    }
    got
}

fn give_back(pages: Vec<PhysAddr>) {
    for p in pages {
        if !pmm::is_retired(p.as_usize()) {
            pmm::free_page(p);
        }
    }
}

/// **Canary** `retire-ignored-canary`: the free is not parked and `claim` takes a retired frame, so the drain hands it out again.
#[test]
fn retired_frame_stays_out() {
    let _g = serial();
    fresh();
    let held = pmm::alloc_page().unwrap();
    assert!(matches!(retire::retire(held.as_usize(), Cause::Reported), Retired::Held { .. }));
    assert_eq!(retire::retire(held.as_usize(), Cause::Reported), Retired::Already);
    pmm::free_page(held);
    let free = first_free(4) + 40 * PAGE_SIZE;
    assert_eq!(retire::retire(free, Cause::Reported), Retired::Free);
    assert!(pmm::is_retired(held.as_usize()) && pmm::is_retired(free));
    let all = drain();
    assert!(all.iter().all(|p| p.as_usize() != held.as_usize() && p.as_usize() != free), "a retired frame was allocated again");
    assert_eq!(all.len() + 2, PAGES - 4 - super::ARRAY, "exactly the two went");
    give_back(all);
}

/// A retirement that lands between the look at a block and its free is not overwritten: the frames are claimed, so it is told to ask again.
/// **Canary** `merge-held-late-store-canary`: the frames are only looked at; the retirement marks a frame that the free then stores over.
#[test]
fn merge_claims_before_it_frees() {
    let _g = serial();
    fresh();
    let blk = pmm::alloc(1, pmm::ANY_COLOUR, pmm::ANY_NODE).unwrap();
    let (took, mut held) = ([0u64; 8], [0u64; 8]);
    held[0] = 0b11;
    pmm::claim_held(blk, 1, &took, &held).unwrap();
    let second = blk.phys() + PAGE_SIZE;
    assert_eq!(retire::retire(second, Cause::Reported), Retired::Busy, "a frame under the merge cannot be retired in the gap");
    assert!(!pmm::is_retired(second));
}

/// A frame retired before the merge keeps the block out of the free lists, and the frames the merge looked at go back as they were.
#[test]
fn merge_refuses_a_retired_frame() {
    let _g = serial();
    fresh();
    let blk = pmm::alloc(1, pmm::ANY_COLOUR, pmm::ANY_NODE).unwrap();
    let (took, mut held) = ([0u64; 8], [0u64; 8]);
    held[0] = 0b11;
    let second = blk.phys() + PAGE_SIZE;
    assert!(matches!(retire::retire(second, Cause::Reported), Retired::Held { .. }));
    assert!(pmm::merge_held(blk, 1, &took, &held).is_err());
    assert!(pmm::is_retired(second));
    pmm::free_page(PhysAddr::new(blk.phys()));
    pmm::free_page(PhysAddr::new(second));
    let all = drain();
    assert!(all.iter().all(|p| p.as_usize() != second), "a retired frame was allocated again");
    give_back(all);
}

/// A frame found in a CPU's cache is remembered, and retired once it reaches the lists.
/// **Canary** `retire-busy-forgotten-canary`: a `Busy` retirement is dropped, so the frame is handed out again.
#[cfg(feature = "pmm-counters")]
#[test]
fn cached_frame_retired_later() {
    let _g = serial();
    fresh();
    pmm::enable_cpu_caches();
    let p = pmm::alloc_page().unwrap();
    pmm::free_page(p);
    assert_eq!(retire::retire(p.as_usize(), Cause::Reported), Retired::Busy, "it sits in this CPU's cache");
    assert_eq!(retire::retry_pending(), 0, "still cached");
    pmm::cpu_cache_stop();
    assert_eq!(retire::retry_pending(), 1, "the cache gave it back and it was retired");
    assert!(pmm::is_retired(p.as_usize()));
    let all = drain();
    assert!(all.iter().all(|q| q.as_usize() != p.as_usize()), "a retired frame was allocated again");
    give_back(all);
}

#[test]
fn retire_held_notifies_domain() {
    let _g = serial();
    fresh();
    #[cfg(feature = "page-owner")]
    crate::page_owner::set_owner_hook(|| 9);
    let p = pmm::alloc_page().unwrap();
    let want = if cfg!(feature = "page-owner") { 9 } else { 0 };
    assert_eq!(retire::retire(p.as_usize(), Cause::Reported), Retired::Held { domain: want });
    let off = (p.as_usize() - pmm::managed_range().0) as u64;
    assert_eq!(retire::record_of(want, p.as_usize(), 1, Cause::Reported), (want, [off, 1, 0]));
    assert_eq!(retire::record_of(0, 0, 3, Cause::Immutable), (0, [u64::MAX, 3, 2]), "an address outside the RAM has no offset");
    pmm::free_page(p);
    assert!(pmm::is_retired(p.as_usize()));
}

/// **Canary** `retire-no-cap-canary`: the cap is not consulted.
#[test]
fn retires_stop_at_cap() {
    let _g = serial();
    fresh();
    let cap = azos_limits::MM_RETIRE_MAX as usize;
    assert!(cap + 3 <= PAGES - 4 - super::ARRAY, "the arena is too small for MM_RETIRE_MAX");
    let at = |i: usize| first_free(4) + i * PAGE_SIZE;
    for i in 0..cap {
        assert_eq!(retire::retire(at(i), Cause::Reported), Retired::Free, "frame {i}");
    }
    for i in cap..cap + 3 {
        assert_eq!(retire::retire(at(i), Cause::Reported), Retired::Capped);
        assert!(!pmm::is_retired(at(i)), "a refused retirement changed the frame");
    }
    assert_eq!((retire::retired(), retire::refused_at_cap()), (cap, 3));
}

#[test]
fn patrol_reads_each_frame_once() {
    let _g = serial();
    fresh();
    assert_eq!(scrub::patrol_with(8, |_| panic!("read without an error source")), 0);
    scrub::set_error_source(true);
    let mut seen = Vec::new();
    while scrub::passes() == 0 {
        scrub::patrol_with(7, |p| seen.push(p));
    }
    let mut sorted = seen.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), seen.len(), "a frame was read twice in one pass");
    assert_eq!(seen.len(), PAGES - 4 - super::ARRAY, "every managed, unreserved frame once");
    assert_eq!(scrub::passes(), 1);
}

/// **Canary** `scrub-skip-canary`: nothing is checked.
#[test]
fn immutable_mismatch_retires() {
    let _g = serial();
    fresh();
    let good = pmm::alloc_page().unwrap();
    let bad = pmm::alloc_page().unwrap();
    let zero = azos_crypto::sha256::sha256(&[0u8; PAGE_SIZE]);
    assert!(scrub::register_immutable(1, good.as_usize(), zero));
    assert!(!scrub::watch(1, good.as_usize()), "registered twice");
    assert!(scrub::register_immutable(2, bad.as_usize(), [0xFF; 32]));
    assert!(!scrub::register_immutable(2, bad.as_usize(), zero), "registered twice");
    let mut hit = Vec::new();
    assert_eq!(scrub::check_immutable(8, |p| hit.push(p)), 2);
    assert_eq!(hit, [bad.as_usize()], "only the frame that differs");
    assert!(pmm::is_retired(bad.as_usize()) && !pmm::is_retired(good.as_usize()));
    assert_eq!(retire::retired(), 1);
    assert!(scrub::intact(1) && !scrub::intact(2));
    assert_eq!(scrub::check_immutable(8, |p| hit.push(p)), 1, "a changed frame is reported once");
    scrub::forget_immutable(1);
    scrub::forget_immutable(2);
    assert_eq!(scrub::check_immutable(8, |p| hit.push(p)), 0);
    assert_eq!(hit.len(), 1);
    pmm::free_page(bad);
    pmm::free_page(good);
    assert!(drain().iter().all(|p| p.as_usize() != bad.as_usize()));
}

/// A report made where no lock may be taken is acted on later, once, and one that finds no room is counted.
///
/// **Canary** `retire-defer-lost-canary`: the report is dropped.
#[test]
fn deferred_report_retires_later() {
    let _g = serial();
    fresh();
    let bad = first_free(4);
    assert!(retire::defer(bad + 8, false), "any address of the page");
    assert!(!pmm::is_retired(bad), "nothing is touched where it is reported");
    let mut told = Vec::new();
    retire::take_deferred(0, |p, r| told.push((p, r)));
    retire::take_deferred(0, |_, _| panic!("told twice"));
    assert_eq!(told, [(bad, Retired::Free)]);
    let room = (0..).take_while(|i| retire::defer(bad + (i + 1) * PAGE_SIZE, true)).count();
    assert!(room > 1 && retire::lost_reports() == 1, "{room} waiting, {} lost", retire::lost_reports());
}

/// One frame corrected again and again goes; the same number over many frames, or over a longer time, does not.
#[test]
fn worn_frame_leaves_service() {
    let _g = serial();
    fresh();
    let limit = azos_limits::MM_RETIRE_CORRECTED as usize;
    let bad = first_free(4);
    for i in 1..=limit {
        assert!(retire::defer(bad, true));
        let mut told = Vec::new();
        retire::take_deferred(i as u64, |p, r| told.push((p, r)));
        assert_eq!(told, if i == limit { vec![(bad, Retired::Free)] } else { vec![] }, "error {i} of {limit}");
    }
    let mut table = [retire::Wear::NONE; 4];
    let mut hit = |frame, now| retire::note_corrected(&mut table, frame, now, 3, 100);
    assert!(!hit(0x1000, 0) && !hit(0x1000, 99) && !hit(0x1000, 100) && !hit(0x1000, 100), "the window started again");
    assert!((0x2000..0x9000).step_by(0x1000).all(|f| !hit(f, 100)), "a storm over many frames wears none out");
    assert!(hit(0x1000, 101), "the frame with the most stayed in the table");
    assert!(!retire::note_corrected(&mut [retire::Wear::NONE; 1], 0x1000, 0, 0, 100), "0: never");
}

/// **A frame its holder gives back while the scrub hashes it goes with the scrub's reference.**
///
/// Mutant `scrub-reads-unheld`.
#[test]
fn scrub_holds_what_it_reads() {
    let _g = serial();
    fresh();
    let p = pmm::alloc_page().unwrap().as_usize();
    assert!(scrub::register_immutable(1, p, [0xFF; 32]));
    let checked = scrub::check_immutable(8, |q| {
        scrub::forget_immutable(1);
        assert!(!crate::cow_table::page_decref(q), "the scrub still holds it");
    });
    assert_eq!(checked, 1);
    assert_eq!(pmm::frame_state(p), Some(F_RESERVED | F_RETIRED), "freed by the scrub, out of service");
}
