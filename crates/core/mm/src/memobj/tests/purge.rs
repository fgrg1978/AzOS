// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Volatile objects.

use super::*;

/// **Canary (by hand).** Dropping the `owner_key` test in
/// `memobj_set_volatile_ref`: the sharer's refusal goes red.
#[test]
fn a_volatile_object_is_toggled_by_its_owner_only() {
    let _g = setup();
    let (cap, r) = create_volatile(A, 1);
    assert_eq!(memobj_describe_ref(r).unwrap().purge, PurgeState::Held, "a new object is in use");
    let (plain, rp) = create(A);
    assert_eq!(memobj_set_volatile_ref(A, rp, true), Err(MemObjError::BadArg), "created without the attribute");

    let theirs = mint(B, r);
    acquire(B, theirs).expect("B shares it");
    assert_eq!(memobj_set_volatile_ref(B, r, true), Err(MemObjError::Cap(CapError::MissingPerms)), "a sharer made it droppable");
    assert_eq!(memobj_describe_ref(r).unwrap().purge, PurgeState::Held);

    assert_eq!(memobj_set_volatile_ref(A, r, true), Ok(false));
    assert_eq!(memobj_describe_ref(r).unwrap().purge, PurgeState::Volatile);
    assert_eq!(memobj_set_volatile_ref(A, r, false), Ok(false));
    assert_eq!(memobj_describe_ref(r).unwrap().purge, PurgeState::Held);
    let _ = (cap, plain);
}

/// **Canary (by hand).** `purge_locked` not clearing
/// `charge_key`: "the charge went back twice" red. Not unmapping: the
/// unmap assertions red.
#[test]
fn reclaim_drops_a_volatile_object_and_the_next_map_says_purged() {
    let _g = setup();
    let _h = Hooks::install();
    let page = azos_arch::PAGE_SIZE;
    azos_sched::shim_set_limit(A, 0);
    // Another object of the Domain, so a charge given back twice shows
    // (the shim's ledger stops at zero).
    let (keep, _) = create(A);
    let (cap, r) = create_volatile(A, 4);
    let theirs = mint(B, r);
    acquire(B, theirs).expect("B shares it");
    assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, 4, MapAccess::RW), Ok(true));
    assert_eq!(memobj_note_mapping_ref(B, r, sp(ROOT_B), VA + 0x10_0000, 4, MapAccess::RO), Ok(true));
    assert_eq!(azos_sched::shim_charged(A), 5);
    let in_use = azos_mm::shim_pages_in_use();

    assert_eq!(memobj_purge_volatile(8, nobody_is_locked), 0, "an object in use was purged");
    assert_eq!(memobj_set_volatile_ref(A, r, true), Ok(false));
    assert_eq!(memobj_purge_volatile(0, nobody_is_locked), 0, "asked for nothing");

    let base = azos_decision::total();
    let epoch = memobj_stale_epoch();
    assert_eq!(memobj_purge_volatile(2, nobody_is_locked), 4, "an object goes whole");
    assert_eq!(azos_mm::shim_pages_in_use(), in_use - 4, "the frames went back");
    assert_eq!(azos_sched::shim_charged(A), 1, "and the charge");
    assert_eq!(unmaps(), vec![(ROOT_A, VA, 4), (ROOT_B, VA + 0x10_0000, 4)], "every holder lost its mapping");
    assert_eq!(memobj_has_mapping_ref(A, r), Ok(false));
    assert_eq!(memobj_has_mapping_ref(B, r), Ok(false));
    assert!(memobj_stale_epoch() > epoch, "the holders' records are stale for their spaces to find");
    assert_eq!(memobj_page_phys_ref(r, 0), Ok(None));
    if azos_decision::ON {
        assert_eq!(
            purge_records_since(base),
            vec![(azos_sched::task_domain(A as usize), [2, (4 * page) as u64, 0])],
            "one record: anonymous pages, the bytes, purged"
        );
    }

    assert_eq!(memobj_describe_ref(r).unwrap().purge, PurgeState::Purged);
    assert_eq!(cap_store::with_table(A, |t| memobj_resolve_map(t, cap, MAP_OP)).unwrap().map(|g| g.r), Err(MemObjError::Purged));
    assert_eq!(memobj_clone(A, r, A, MemPerms::ReadWrite), Err(MemObjError::Purged));
    assert_eq!(memobj_set_volatile_ref(A, r, false), Ok(true), "the owner is told");
    assert_eq!(memobj_set_volatile_ref(A, r, true), Ok(true));
    assert_eq!(memobj_describe_ref(r).unwrap().purge, PurgeState::Purged, "it does not come back");
    assert_eq!(memobj_purge_volatile(8, nobody_is_locked), 0, "nothing left to take");
    assert_eq!(memobj_with_span_ref(r, 1, |_| ()), Ok(None), "the kernel has no frame to touch");
    let mut out = [0usize; 4];
    assert_eq!(memobj_frames_pin(r, &mut out), Err(MemObjError::Purged));

    release(B, theirs).expect("B lets go");
    release(A, cap).expect("A lets go");
    assert_eq!(azos_mm::shim_pages_in_use(), in_use - 4);
    assert_eq!(azos_sched::shim_charged(A), 1, "the charge went back twice");
    assert_eq!(memobj_info(LAYOUT.idx(r)), None, "the object is gone");
    release(A, keep).expect("A lets go of the other one");
    assert_eq!(azos_sched::shim_charged(A), 0);
}

/// **Canaries** (`--features`, by hand; each must fail this
/// test): `memobj-purge-held-canary` (the in-use object is taken),
/// `memobj-purge-kernel-held-canary` (the pinned one), and
/// `memobj-purge-locked-canary` (the locked Domain's).
#[test]
fn reclaim_never_takes_an_object_in_use_pinned_shared_or_locked() {
    let _g = setup();
    let _h = Hooks::install();

    let (cap, r) = create_volatile(A, 1);
    LOCKED_ASKED.store(0, core::sync::atomic::Ordering::Relaxed);
    assert_eq!(memobj_purge_volatile(8, nobody_is_locked), 0, "an object in use was purged");
    assert_eq!(LOCKED_ASKED.load(core::sync::atomic::Ordering::Relaxed), 0, "the locked scan ran for an object in use");

    assert_eq!(memobj_set_volatile_ref(A, r, true), Ok(false));
    let mut out = [0usize; 2];
    assert_eq!(memobj_frames_pin(r, &mut out), Ok(1));
    assert_eq!(memobj_purge_volatile(8, nobody_is_locked), 0, "an object the kernel pinned was purged");
    memobj_frames_unpin(r);

    let copy = memobj_clone_cap(A, cap, MemPerms::ReadWrite, 0).expect("clone");
    assert_ne!(memobj_describe_ref(r).unwrap().cow_shared, 0, "precondition: the frames are shared");
    assert_eq!(memobj_purge_volatile(8, nobody_is_locked), 0, "an object a clone shares was purged");
    release(A, copy).expect("the clone goes");
    assert_ne!(memobj_describe_ref(r).unwrap().cow_shared, 0, "the mark outlives the clone");

    assert_eq!(memobj_pin_ref(A, r), Ok(true));
    assert_eq!(memobj_purge_volatile(8, nobody_is_locked), 0, "an object with a pinned holder was purged");
    {
        let mut regions = MEMOBJS.lock();
        let i = live_index(&regions, r).unwrap();
        for h in regions[i].holders.iter_mut() {
            h.pinned = false;
        }
    }

    assert_eq!(memobj_purge_volatile(8, a_is_locked), 0, "a mem=locked Domain's object was purged");
    assert_eq!(azos_sched::shim_charged(A), 1);

    assert_eq!(memobj_purge_volatile(8, nobody_is_locked), 1);
    assert_eq!(azos_sched::shim_charged(A), 0);
}

/// **Canary (by hand).** `memobj_pin_for_map` answering `Ok(false)`
/// for a volatile object: the purge assertion red.
#[test]
fn a_mapping_in_flight_keeps_a_volatile_object_from_being_purged() {
    let _g = setup();
    let (_plain, rp) = create(A);
    assert_eq!(memobj_pin_for_map(rp), Ok(false), "nothing to give back for an object that is not volatile");

    let (_cap, r) = create_volatile(A, 2);
    assert_eq!(memobj_set_volatile_ref(A, r, true), Ok(false));
    assert_eq!(memobj_pin_for_map(r), Ok(true));
    assert_eq!(memobj_purge_volatile(8, nobody_is_locked), 0, "purged under a mapping being built");
    memobj_frames_unpin(r);
    assert_eq!(memobj_purge_volatile(8, nobody_is_locked), 2);
    assert_eq!(memobj_pin_for_map(r), Err(MemObjError::Purged));
    assert_eq!(memobj_pin_for_map(0), Err(STALE), "a name that is no object");
}

/// **Canary (by hand).** Removing `record_purge` from
/// `memobj_paged_drop_clean`: red.
#[test]
fn dropping_clean_cache_pages_writes_a_purge_record() {
    let _g = setup();
    let page = azos_arch::PAGE_SIZE;
    let (_f, r, _) = window();
    let mut b = [0u8; 1];
    for i in 0..2 {
        memobj_paged_read_ref(r, i * page, &mut b).unwrap();
    }
    let base = azos_decision::total();
    assert_eq!(memobj_paged_drop_clean(8), 2);
    assert_eq!(memobj_paged_drop_clean(8), 0);
    if azos_decision::ON {
        assert_eq!(purge_records_since(base), vec![(0, [1, (2 * page) as u64, 0])]);
    }
    assert_eq!(memobj_paged_close_ref(r), Ok(()));
}

/// A Domain over its own watermark drops its own volatile objects and no other Domain's.
/// Mutant `purge-of-any-domain`: B's object goes too.
#[test]
fn a_domain_purge_takes_only_its_own_volatile_objects() {
    let _g = setup();
    let _h = Hooks::install();
    let (cap_a, ra) = create_volatile(A, 2);
    let (cap_b, rb) = create_volatile(B, 3);
    assert_eq!(memobj_set_volatile_ref(A, ra, true), Ok(false));
    assert_eq!(memobj_set_volatile_ref(B, rb, true), Ok(false));
    let a = cap_store::domain_key_of(A);

    assert_eq!(memobj_purge_volatile_of(0, 8, nobody_is_locked), 0, "no Domain names no objects");
    assert_eq!(memobj_purge_volatile_of(a, 8, nobody_is_locked), 2, "A's object, whole");
    assert_eq!(memobj_describe_ref(ra).unwrap().purge, PurgeState::Purged);
    assert_eq!(memobj_describe_ref(rb).unwrap().purge, PurgeState::Volatile, "B's is not A's to drop");
    assert_eq!(memobj_purge_volatile_of(a, 8, nobody_is_locked), 0, "nothing of A's is left");

    release(A, cap_a).expect("A lets go");
    release(B, cap_b).expect("B lets go");
    assert_eq!(azos_mm::shim_pages_in_use(), 0);
}
