// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A Domain with several address spaces.

use super::*;

/// **Canary.** `memobj-mapping-by-domain-canary`: the record is the
/// Domain's wherever it is, and B's unmap takes A's.
#[test]
fn one_process_of_a_domain_never_takes_another_spaces_record() {
    let _g = setup();
    let _h = Hooks::install();
    let _d = TwoSpaces::new();
    let r = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
    assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, 1, MapAccess::RW), Ok(true));
    assert_eq!(memobj_has_mapping_ref(B, r), Ok(false), "B maps nothing of its own");
    assert_eq!(memobj_resolve_mapped(B, VA), None, "A's address names nothing in B's space");
    assert_eq!(memobj_take_mapping_ref(B, r), Ok(None), "B's unmap takes nothing");
    assert_eq!(memobj_has_mapping_ref(A, r), Ok(true), "A's record is still there");
    assert_eq!(memobj_resolve_mapped(A, VA).map(|(_, off)| off), Some(0));
    assert_eq!(memobj_take_mapping_ref(A, r), Ok(Some((VA, 1))));
    azos_sched::shim_set_shared(A, Some(false));
    memobj_release_all(A);
    assert_eq!(refs(LAYOUT.idx(r)), None);
}

/// **Canary.** `memobj-space-kept-at-exit-canary`: A's record stays naming
/// its freed root, and B's map is refused.
#[test]
fn a_members_exit_takes_its_spaces_records_and_the_successor_maps() {
    let _g = setup();
    let _h = Hooks::install();
    let _d = TwoSpaces::new();
    let cap = memobj_create_cap(A, 1, &MemSpec::anon(MemPerms::ReadWrite)).unwrap();
    let r = cap_store::get(A, cap, CapPerms::READ).unwrap();
    assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, 1, MapAccess::RW), Ok(true));
    azos_sched::shim_set_shared(A, Some(true));
    memobj_release_all(A);
    assert_eq!(refs(LAYOUT.idx(r)), Some(1), "the Domain's reference outlives A");
    assert!(!memobj_books_ref(r, ROOT_A, VA), "the record of A's space went with it");
    assert_eq!(memobj_note_mapping_ref(B, r, sp(ROOT_B), VA, 1, MapAccess::RW), Ok(true), "the successor maps it");
    assert!(transfer(A, C, cap, false, None).is_ok(), "the capability leaves the Domain");
    azos_sched::shim_set_shared(B, Some(false));
    memobj_release_all(B);
    memobj_release_all(C);
    let unmaps = UNMAPS.lock().unwrap().clone();
    assert!(unmaps.iter().all(|&(root, _, _)| root != ROOT_A), "nothing went through A's freed root: {unmaps:?}");
    assert!(unmaps.contains(&(ROOT_B, VA, 1)), "B's mapping was taken through B's root");
    assert_eq!(refs(LAYOUT.idx(r)), None);
}

/// **Canary.** `memobj-last-release-no-unmap-canary`: the record is
/// forgotten and A's leaves outlive the frames.
#[test]
fn the_last_member_unmaps_a_live_members_mapping_before_the_frames_go() {
    let _g = setup();
    let _h = Hooks::install();
    let _d = TwoSpaces::new();
    let r = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
    assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, 1, MapAccess::RW), Ok(true));
    azos_sched::shim_set_shared(A, Some(true));
    azos_sched::shim_set_shared(B, Some(false));
    memobj_release_all(B);
    assert_eq!(UNMAPS.lock().unwrap().as_slice(), &[(ROOT_A, VA, 1)], "unmapped through A's live root");
    assert_eq!(refs(LAYOUT.idx(r)), None, "then the reference went");
    memobj_release_all(A);
    assert_eq!(UNMAPS.lock().unwrap().len(), 1);
}

/// **Canary.** `memobj-mapping-by-domain-canary`: B's exec forgets A's
/// record too, and A's leaves are named by nothing.
#[test]
fn an_exec_forgets_the_records_of_the_space_it_leaves_and_no_other() {
    let _g = setup();
    let _h = Hooks::install();
    let _d = TwoSpaces::new();
    let r = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
    assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, 1, MapAccess::RW), Ok(true));
    memobj_exec(B, ROOT_B);
    assert!(memobj_books_ref(r, ROOT_A, VA), "B's exec leaves A's record alone");
    memobj_exec(A, ROOT_A);
    assert!(!memobj_books_ref(r, ROOT_A, VA), "A's exec forgets it");
    assert!(UNMAPS.lock().unwrap().is_empty(), "an exec unmaps nothing");
    azos_sched::shim_set_shared(A, Some(false));
    memobj_release_all(A);
    assert_eq!(refs(LAYOUT.idx(r)), None);
}

/// **Canary.** `memobj-pin-not-asked-canary`: no Domain is asked, and the
/// real-time Domain's object is taken.
#[test]
fn a_pin_is_the_domains_and_outlives_the_thread_that_took_the_reference() {
    let _g = setup();
    let key = holder_key(A).unwrap();
    let r = memobj_create_spec(A, 1, &MemSpec { attrs: ATTR_SWAPPABLE, ..MemSpec::anon(MemPerms::ReadWrite) }).expect("create");
    let t = Thread::of(B, A);
    memobj_acquire_ref(B, r).expect("the thread takes a reference");
    drop(t);
    azos_sched::shim_pin_domain(key, A);
    let candidate = || {
        let mut regions = MEMOBJS.lock();
        let i = live_index(&regions, r).unwrap();
        let key = regions[i].charge_key;
        swap_candidate(&mut regions[i], key)
    };
    assert!(!candidate(), "the Domain pins it after the acquiring thread is gone");
    azos_sched::shim_pin_domain(key, 0);
    assert!(candidate(), "nothing of the Domain pins: the storm's");
    memobj_release_all(A);
    assert_eq!(refs(LAYOUT.idx(r)), None);
}

/// **Canary.** `memobj-rekey-skipped-canary`: the rows keep the ended
/// Domain's key, B no longer finds its mapping and the last member's exit
/// leaves the object behind.
#[test]
#[cfg(feature = "driver-swap")]
fn swap_rekeys_successor_objects() {
    let _g = setup();
    let _h = Hooks::install();
    azos_sched::shim_set_space(B, ROOT_B);
    let (from, to) = (holder_key(B).unwrap(), holder_key(A).unwrap());
    let r = memobj_create_ref(B, 1, MemPerms::ReadWrite).expect("create");
    assert_eq!(memobj_note_mapping_ref(B, r, sp(ROOT_B), VA, 1, MapAccess::RW), Ok(true));
    let shared = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
    assert!(!memobj_domains_share(from, to), "nothing both hold yet");
    memobj_acquire_ref(B, shared).expect("acquire");
    assert!(memobj_domains_share(from, to), "an object both hold");
    while memobj_release_ref(B, shared).is_ok() {}
    let held = memobj_rekey_reserve(from, to).expect("no limit");
    assert!(memobj_rekey(from, to, held, || true));
    let _d = TwoSpaces::new();
    assert_eq!(memobj_owner(LAYOUT.idx(r)), Some(to), "the joined Domain owns it");
    assert_eq!(memobj_has_mapping_ref(B, r), Ok(true), "B's record, in B's space, is the Domain's");
    azos_sched::shim_set_shared(A, Some(true));
    memobj_release_all(A);
    azos_sched::shim_set_shared(B, Some(false));
    memobj_release_all(B);
    assert_eq!((refs(LAYOUT.idx(r)), refs(LAYOUT.idx(shared))), (None, None), "the last member released both");
}
