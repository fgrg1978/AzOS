// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The holder is the Domain.

use super::*;

/// **Canary.** `memobj-holder-per-thread-canary`: holders are keyed by the
/// thread again, so B takes a row of its own.
#[test]
fn two_threads_of_one_domain_hold_one_row() {
    let _g = setup();
    let r = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
    let _t = Thread::of(B, A);
    assert_eq!(memobj_acquire_ref(B, r).map(|(n, _)| n), Ok(1));
    assert_eq!(rows(r), 1, "one Domain, one holder row");
    assert_eq!(refs(LAYOUT.idx(r)), Some(2));
    let key = holder_key(A).unwrap();
    assert_eq!(holder_key(B).unwrap(), key, "the thread names its Domain");
    assert_eq!(memobj_owner(LAYOUT.idx(r)), Some(key), "the Domain owns it");
    drop(_t);
    memobj_release_all(A);
    assert_eq!(refs(LAYOUT.idx(r)), None, "the last member took the references with it");
}

/// **Canary.** `memobj-holder-tid-fallback-canary`: the dead TID keys its
/// own row, which is A's.
#[test]
fn a_tid_that_names_no_task_books_nothing() {
    let _g = setup();
    let r = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
    let dead = holder_key(A).unwrap();
    assert!(azos_sched::idx_for_tid(dead).is_none(), "a TID that names no task");
    assert_eq!(memobj_acquire_ref(dead, r).err(), Some(MemObjError::Closed));
    assert_eq!(memobj_release_ref(dead, r).err(), Some(MemObjError::Closed));
    assert_eq!(memobj_move(A, dead, r).err(), Some(MemObjError::BadArg));
    assert_eq!(refs(LAYOUT.idx(r)), Some(1), "A's reference is untouched");
    assert!(memobj_create_ref(dead, 1, MemPerms::ReadWrite).is_none(), "and nothing is made for it");
    memobj_release_all(A);
    assert_eq!(refs(LAYOUT.idx(r)), None);
}

/// **Canary.** The guard in `memobj_release_all` dropped: B's exit gives the
/// Domain's references back (see `memobj-release-at-thread-exit-canary`).
#[test]
fn a_threads_exit_keeps_the_domains_reference() {
    let _g = setup();
    let r = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
    let t = Thread::of(B, A);
    memobj_acquire_ref(B, r).expect("acquire");
    memobj_release_all(B);
    assert_eq!(refs(LAYOUT.idx(r)), Some(2), "a thread's exit released the Domain's references");
    drop(t);
    memobj_release_all(A);
    assert_eq!(refs(LAYOUT.idx(r)), None);
}

/// **Canary.** `memobj-release-at-thread-exit-canary`: B's exit releases the
/// Domain's references and the frames go back while A still holds the object.
#[test]
fn the_domains_charge_comes_back_once_at_the_last_member() {
    let _g = setup();
    let before = azos_sched::shim_charged(A);
    let r = memobj_create_ref(A, 2, MemPerms::ReadWrite).expect("create");
    assert_eq!(azos_sched::shim_charged(A), before + 2, "the frames are the Domain's");
    let t = Thread::of(B, A);
    memobj_acquire_ref(B, r).expect("acquire");
    memobj_release_all(B);
    assert_eq!(azos_sched::shim_charged(A), before + 2, "a thread's exit gave the charge back");
    drop(t);
    memobj_release_all(A);
    assert_eq!(azos_sched::shim_charged(A), before, "the last member returns it, once");
    assert_eq!(refs(LAYOUT.idx(r)), None);
}

/// **Canary.** `memobj-holder-per-thread-canary`: B and D are two holders,
/// so the second MOVE goes through.
#[test]
fn the_move_receiver_is_the_domain() {
    let _g = setup();
    let r = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
    let t = Thread::of(C, B);
    assert!(memobj_move(A, C, r).expect("move").transferred);
    assert_eq!(memobj_owner(LAYOUT.idx(r)), Some(holder_key(B).unwrap()), "the receiver's Domain owns it");
    assert_eq!(memobj_move(B, C, r).err(), Some(MemObjError::BadArg), "B and C are one Domain");
    assert_eq!(rows(r), 1);
    drop(t);
    memobj_release_all(B);
    assert_eq!(refs(LAYOUT.idx(r)), None);
}

/// **Canary.** `memobj-holder-per-thread-canary`: B is a fresh owner with a
/// quota of its own.
#[test]
fn the_object_quota_is_the_domains() {
    let _g = setup();
    let t = Thread::of(B, A);
    let made: Vec<u32> = (0..MAX_MEMOBJS_PER_DOMAIN).map(|_| memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("under quota")).collect();
    assert!(memobj_create_ref(B, 1, MemPerms::ReadWrite).is_none(), "a thread of the Domain is over its quota");
    let other = memobj_create_ref(C, 1, MemPerms::ReadWrite).expect("another Domain has its own");
    drop(t);
    memobj_release_all(A);
    memobj_release_all(C);
    assert_eq!((made.len(), refs(LAYOUT.idx(other))), (MAX_MEMOBJS_PER_DOMAIN, None));
}
