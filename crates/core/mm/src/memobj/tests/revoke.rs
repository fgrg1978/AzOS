// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A revoked share and the holder table.

use super::*;

/// **Canary** `memobj-sweep-no-hook-canary`: the sweep does not call the
/// hook (boot had not registered it); the unmaps row fails and B and C still
/// map the object.
#[test]
fn a_revoked_share_loses_its_mapping_and_its_references() {
    let _g = setup();
    let _h = Hooks::install();
    let (cap_a, r) = created_and_mapped_by_a(3);
    let cap_b = shared_and_mapped(A, B, cap_a, ROOT_B, VA_B, 2);
    let cap_c = shared_and_mapped(A, C, cap_a, ROOT_C, VA_C, 1);
    assert_eq!(refs(LAYOUT.idx(r)), Some(3), "A, B and C each hold one");

    let epoch = memobj_stale_epoch();
    let kept = cap_store::revoke_derived(A, cap_a.raw()).expect("A revokes what it derived");
    assert!(memobj_stale_epoch() > epoch, "the revoked mappings are stale for their spaces to find");
    assert_eq!(unmaps(), vec![(ROOT_B, VA_B, 2), (ROOT_C, VA_C, 1)], "B's and C's spaces, nothing of A's");
    for tid in [B, C] {
        assert_eq!(memobj_has_mapping_ref(tid, r), Ok(false), "the record of {tid} is gone");
    }
    assert_eq!(refs(LAYOUT.idx(r)), Some(1), "only A's reference is left");
    assert!(cap_store::get(B, cap_b, CapPerms::READ).is_err() && cap_store::get(C, cap_c, CapPerms::READ).is_err());
    assert_eq!(memobj_has_mapping_ref(A, r), Ok(true), "the revoker keeps its mapping");
    assert!(memobj_books_ref(r, ROOT_A, VA), "the revoker's mapping is still booked");
    assert!(!memobj_books_ref(r, ROOT_B, VA_B) && !memobj_books_ref(r, ROOT_C, VA_C));
    assert!(cap_store::get(A, Cap::<Shm>::from_raw(kept), CapPerms::READ).is_ok(), "and a capability that resolves");

    memobj_warrant_swept(r, cap_store::domain_key_of(B));
    assert_eq!(UNMAPS.lock().unwrap().len(), 2, "a second sweep of the same Domain takes nothing");
    release_all_holders(&[A], r);
    assert_eq!(azos_mm::shim_pages_in_use(), 0);
}

/// **Canary** `memobj-sweep-every-domain-canary`: `memobj_warrant_swept`
/// ignores `owner` (takes every holder); D's mapping goes too and "D is not
/// swept" fails.
#[test]
fn the_sweep_reaches_a_share_of_a_share_and_spares_other_objects_and_domains() {
    const D: u32 = 24;
    let _g = setup();
    cap_store::reset(D);
    let _h = Hooks::install();
    let (cap_a, r) = created_and_mapped_by_a(2);
    let other = memobj_create_cap(A, 1, &MemSpec::anon(MemPerms::ReadWrite)).unwrap();
    let other_r = cap_store::get(A, other, CapPerms::READ).unwrap();
    let other_b = transfer(A, B, other, true, None).expect("the second object is shared too");
    acquire(B, other_b).unwrap();
    assert_eq!(memobj_note_mapping_ref(B, other_r, sp(ROOT_B), VA_B + 0x10_0000, 1, MapAccess::RW), Ok(true));

    let cap_b = shared_and_mapped(A, B, cap_a, ROOT_B, VA_B, 2);
    let cap_c = shared_and_mapped(B, C, cap_b, ROOT_C, VA_C, 2);
    // D holds a reference to `r` with no capability from this warrant tree.
    memobj_acquire_ref(D, r).expect("D takes a reference");
    assert_eq!(memobj_note_mapping_ref(D, r, sp(0xD000), VA_C + 0x10_0000, 2, MapAccess::RW), Ok(true));
    UNMAPS.lock().unwrap().clear();

    cap_store::revoke_derived(A, cap_a.raw()).expect("A revokes");
    assert_eq!(unmaps(), vec![(ROOT_B, VA_B, 2), (ROOT_C, VA_C, 2)], "B's and its pass-on C's");
    assert!(cap_store::get(C, cap_c, CapPerms::READ).is_err(), "the share of a share is revoked");
    assert_eq!(memobj_has_mapping_ref(B, other_r), Ok(true), "B's other object is left alone");
    assert_eq!(memobj_has_mapping_ref(D, r), Ok(true), "D is not swept");
    assert_eq!(memobj_has_mapping_ref(A, r), Ok(true));
    release_all_holders(&[A, D], r);
    release_all_holders(&[A, B], other_r);
    assert_eq!(azos_mm::shim_pages_in_use(), 0);
}

/// **Canary** `memobj-sweep-no-retain-canary`: the sweep skips
/// `note_held`; B's mapping goes and "B keeps its mapping" fails.
#[test]
fn a_domain_that_still_holds_the_object_by_another_capability_keeps_its_mapping() {
    let _g = setup();
    let _h = Hooks::install();
    let (cap_a, r) = created_and_mapped_by_a(2);
    let shared = shared_and_mapped(A, B, cap_a, ROOT_B, VA_B, 2);
    let own = mint_with(B, r, CapPerms::RW.union(CapPerms::MAP));
    UNMAPS.lock().unwrap().clear();

    cap_store::revoke_derived(A, cap_a.raw()).expect("A revokes");
    assert!(cap_store::get(B, shared, CapPerms::READ).is_err(), "the share is swept");
    assert!(cap_store::get(B, own, CapPerms::READ).is_ok(), "B's other capability resolves");
    assert!(UNMAPS.lock().unwrap().is_empty(), "nothing of B's is unmapped");
    assert_eq!(memobj_has_mapping_ref(B, r), Ok(true), "B keeps its mapping");
    assert_eq!(refs(LAYOUT.idx(r)), Some(2), "and its reference");
    release_all_holders(&[A, B], r);
    assert_eq!(azos_mm::shim_pages_in_use(), 0);
}

/// **Canary (by hand):** drop the `h.pinned` test from
/// `memobj_revoke_holder_ref`; B's pinned reference goes and the "still
/// pinned" row fails.
#[test]
fn a_pinned_holder_keeps_its_pinned_reference_when_its_share_is_revoked() {
    let _g = setup();
    let _h = Hooks::install();
    let (cap_a, r) = created_and_mapped_by_a(2);
    let cap_b = shared_and_mapped(A, B, cap_a, ROOT_B, VA_B, 2);
    assert_eq!(memobj_pin_ref(B, r), Ok(true));
    assert_eq!(refs(LAYOUT.idx(r)), Some(2), "A's one, and B's, which the pin marks");

    cap_store::revoke_derived(A, cap_a.raw()).expect("A revokes");
    assert_eq!(unmaps(), vec![(ROOT_B, VA_B, 2)], "the mapping the record names is unmapped");
    assert_eq!(memobj_has_mapping_ref(B, r), Ok(false));
    assert_eq!(refs(LAYOUT.idx(r)), Some(2), "A's, and B's pinned one: no frame goes back under B's stranded PTEs");
    assert!(cap_store::get(B, cap_b, CapPerms::READ).is_err());
    memobj_release_all(B);
    assert_eq!(refs(LAYOUT.idx(r)), Some(1), "the exit gives the pinned one back");
    release_all_holders(&[A], r);
    assert_eq!(azos_mm::shim_pages_in_use(), 0);
}

/// **Canary** `memobj-sweep-no-hook-canary` does not apply (the hook is not
/// reached); by hand: make `clear_all` revoke what it forwards
/// (`clear_all` owing a revocation): B's capability is swept, its
/// mapping unmapped, and every row below fails.
#[test]
fn a_sharers_exit_leaves_the_share_and_its_mapping() {
    let _g = setup();
    let _h = Hooks::install();
    let (cap_a, r) = created_and_mapped_by_a(2);
    let cap_b = shared_and_mapped(A, B, cap_a, ROOT_B, VA_B, 2);
    UNMAPS.lock().unwrap().clear();

    cap_store::reset(A);
    memobj_release_all(A);
    assert!(unmaps().is_empty(), "no unmap was shot at B's mapping (A's own goes with its address space)");
    assert!(cap_store::get(B, cap_b, CapPerms::READ).is_ok(), "B's capability still resolves");
    assert_eq!(memobj_has_mapping_ref(B, r), Ok(true), "B keeps its mapping");
    assert_eq!(refs(LAYOUT.idx(r)), Some(1), "and its reference, alone now");
    let grant = cap_store::with_table(B, |t| memobj_resolve_map(t, cap_b, MAP_OP)).unwrap();
    assert!(grant.is_ok(), "B can still map it");
    assert!(azos_mm::shim_pages_in_use() > 0, "the object lives on");
    release_all_holders(&[B], r);
    assert_eq!(azos_mm::shim_pages_in_use(), 0);
}

/// **Canary** (by hand): re-parent to 0 in `sweep_dead` (`Fate::Reparent(0)`
/// always): the revoke finds nothing and "C loses the object" fails.
#[test]
fn a_revoke_reaches_the_share_of_a_share_whose_middle_link_was_closed() {
    let _g = setup();
    let _h = Hooks::install();
    let (cap_a, r) = created_and_mapped_by_a(2);
    let cap_b = shared_and_mapped(A, B, cap_a, ROOT_B, VA_B, 2);
    let cap_c = shared_and_mapped(B, C, cap_b, ROOT_C, VA_C, 1);
    memobj_take_mapping_ref(B, r).expect("B unmaps");
    UNMAPS.lock().unwrap().clear();
    cap_store::with_table(B, |t| memobj_release_cap(B, t, cap_b)).unwrap().expect("B closes");
    assert!(cap_store::get(B, cap_b, CapPerms::READ).is_err(), "B's handle is gone");
    assert!(cap_store::get(C, cap_c, CapPerms::READ).is_ok(), "C's share stays");
    assert_eq!(memobj_has_mapping_ref(C, r), Ok(true), "C keeps its mapping");
    assert!(UNMAPS.lock().unwrap().is_empty(), "nothing of C's was unmapped");

    cap_store::revoke_derived(A, cap_a.raw()).expect("A revokes what it derived");
    assert!(cap_store::get(C, cap_c, CapPerms::READ).is_err(), "C loses the object");
    assert_eq!(unmaps(), vec![(ROOT_C, VA_C, 1)], "and its mapping");
    assert_eq!(memobj_has_mapping_ref(C, r), Ok(false));
    assert_eq!(refs(LAYOUT.idx(r)), Some(1), "only A's reference is left");
    release_all_holders(&[A], r);
    assert_eq!(azos_mm::shim_pages_in_use(), 0);
}

#[test]
fn the_holder_table_is_bounded_and_the_next_mapper_is_refused() {
    let _g = setup();
    let _h = Hooks::install();
    azos_sched::shim_set_current(A, 0x1000);
    let cap = memobj_create_cap(A, 1, &MemSpec::anon(MemPerms::ReadWrite)).unwrap();
    let r = cap_store::get(A, cap, CapPerms::READ).unwrap();
    // Live tasks of Domains of their own: TIDs below the shim's MAX_TASKS.
    let tids: Vec<u32> = (0..MAX_MEMOBJ_HOLDERS as u32).map(|k| if k == 0 { A } else { 30 + k }).collect();
    assert!(tids.iter().all(|&t| azos_sched::idx_for_tid(t).is_some()));
    for (k, &tid) in tids.iter().enumerate() {
        if tid != A {
            memobj_acquire_ref(tid, r).expect("a holder slot is free");
        }
        let root = 0x1_0000 + k * 0x1000;
        assert_eq!(memobj_note_mapping_ref(tid, r, sp(root), VA + k * 0x10_0000, 1, MapAccess::RW), Ok(true));
    }
    assert_eq!(memobj_acquire_ref(30 + MAX_MEMOBJ_HOLDERS as u32, r), Err(MemObjError::Closed), "the list is full");
    release_all_holders(&tids, r);
}

#[test]
fn a_cow_clone_shares_frames_until_the_break_and_the_last_release_frees_them() {
    let _g = setup();
    let _h = Hooks::install();
    azos_sched::shim_set_current(A, 0x1000);
    let cap = memobj_create_cap(A, 2, &MemSpec::anon(MemPerms::ReadWrite)).unwrap();
    let src = cap_store::get(A, cap, CapPerms::READ).unwrap();
    let shared: Vec<usize> = (0..2).map(|i| memobj_page_phys_ref(src, i).unwrap().unwrap()).collect();
    let clone = memobj_clone(A, src, B, MemPerms::ReadWrite).expect("clone");
    assert_eq!(memobj_page_phys_ref(clone, 0), Ok(Some(shared[0])), "the clone shares the frame");
    assert_eq!(memobj_cow_break(clone, 0), Ok(()));
    let own = memobj_page_phys_ref(clone, 0).unwrap().unwrap();
    assert_ne!(own, shared[0]);
    release_all_holders(&[A], src);
    assert_eq!(memobj_info(LAYOUT.idx(src)), None);
    assert_eq!(azos_mm::shim_free_count(shared[1]), 0, "still held by the clone");
    assert_eq!(azos_mm::shim_free_count(shared[0]), 1, "page 0 had one sharer left: the source");
    release_all_holders(&[B], clone);
    assert_eq!(azos_mm::shim_pages_in_use(), 0);
}

/// A write revoke tells the Domains it reaches that hold a writable mapping, no other, and is settled once they unmapped.
/// Mutants `write-notice-every-holder` (D is told), `write-notice-settled-at-once` (settled while B writes).
#[test]
fn a_write_revoke_tells_the_writers_it_reaches_and_settles_when_they_unmap() {
    const D: u32 = 24;
    let _g = setup();
    cap_store::reset(D);
    let _h = Hooks::install();
    let (cap_a, r) = created_and_mapped_by_a(2);
    shared_and_mapped(A, B, cap_a, ROOT_B, VA_B, 2);
    memobj_acquire_ref(D, r).expect("D takes a reference");
    assert_eq!(memobj_note_mapping_ref(D, r, sp(0xD000), VA_C + 0x10_0000, 2, MapAccess::RW), Ok(true));
    let key = cap_store::domain_key_of;
    let below = |k| cap_store::held_below(A, cap_a.raw(), k, azos_abi::cap::ty::SHM, r);
    assert!(below(key(B)), "B's copy is below A's");
    assert!(!below(key(D)) && !below(key(A)), "D holds no capability below it, and A's own is not below itself");

    let told = memobj_write_revoke_tell(r, key(A), false, below, |_| true);
    if WRITE_REVOKE_NOTICE_MS == 0 {
        assert!(told.is_empty(), "with the option 0 nobody is told");
    } else {
        assert_eq!(told.keys(), &[key(B)], "the writer the revoke reaches, not D, not the revoker");
        assert!(memobj_write_revoke_tell(r, key(A), true, below, |_| true).is_empty(), "a real-time revoker tells nobody");
        assert!(memobj_write_revoke_tell(r, key(A), false, below, |_| false).is_empty(), "a Domain with no watch is not waited for");
        assert!(!memobj_write_revoke_settled(r, &told), "B still maps it writable");
    }
    assert_eq!(memobj_unmap_begin_ref(B, r), Ok(Some((VA_B, 2))));
    memobj_unmap_end_ref(B, r);
    assert!(memobj_write_revoke_settled(r, &told), "B unmapped");

    cap_store::revoke_derived(A, cap_a.raw()).expect("A revokes");
    assert_eq!(memobj_has_mapping_ref(D, r), Ok(true), "D is not swept");
    release_all_holders(&[A, D], r);
    assert_eq!(azos_mm::shim_pages_in_use(), 0);
}

/// Who waits: nobody with the option 0, while contained, or for a real-time revoker.
#[test]
fn a_write_revoke_waits_only_with_time_set_uncontained_and_not_real_time() {
    assert!(write_revoke_waits(20, false, false));
    assert!(!write_revoke_waits(0, false, false));
    assert!(!write_revoke_waits(20, true, false));
    assert!(!write_revoke_waits(20, false, true));
}
