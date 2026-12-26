// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The holder is the Domain.

use super::super::share::{LET_GO, SHARED};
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
    memobj_acquire_ref(C, r).expect("taken");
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

/// **A fork gets no second share.** B is a copy of A: the objects and file windows of both count as one program's, whichever of
/// the two asks. A Domain that is no copy has its own.
/// Mutant `memobj-share-per-fork`.
#[test]
fn a_fork_shares_the_quota() {
    let _g = setup();
    let key = |tid| holder_key(tid).unwrap();
    azos_sched::shim_copy_domain(key(B), key(A));
    let made = (0..MAX_MEMOBJS_PER_DOMAIN - 2).filter(|_| memobj_create_ref(A, 1, MemPerms::ReadWrite).is_some()).count();
    assert_eq!(made, MAX_MEMOBJS_PER_DOMAIN - 2);
    let share = memobj_share_of(key(A));
    assert_eq!(memobj_share_of(key(B)), share);
    assert!(memobj_window_charge(share), "a window of the first");
    assert!(memobj_create_ref(B, 1, MemPerms::ReadWrite).is_some(), "the last of the share goes to the copy");
    assert!(memobj_create_ref(B, 1, MemPerms::ReadWrite).is_none(), "the copy has a share of its own");
    assert!(!memobj_window_charge(share));
    assert!(memobj_create_ref(A, 1, MemPerms::ReadWrite).is_none(), "the first does not see what its copy holds");
    assert!(memobj_create_ref(C, 1, MemPerms::ReadWrite).is_some(), "another program has its own");
    memobj_window_uncharge(share);
    assert!(memobj_create_ref(B, 1, MemPerms::ReadWrite).is_some(), "room in the share is room for both");
    azos_sched::shim_copy_domain(key(B), 0);
    for tid in [A, B, C] {
        memobj_release_all(tid);
    }
}

/// **Fork, create, exit, again and again, fills one share and no more.** The parent holds what each copy made, as a pipe it
/// inherited, so the objects outlive their owner; its key then names no Domain, or one that has nothing to do with them.
/// Mutant `memobj-share-of-the-dead`: an object is asked for by its owner, and the loop never ends.
#[test]
fn fork_loop_fills_one_share() {
    let _g = setup();
    let key = |tid| holder_key(tid).unwrap();
    let mut held = 0;
    while held < 2 * MAX_MEMOBJS_PER_DOMAIN {
        azos_sched::shim_copy_domain(key(B), key(A));
        let Some(r) = memobj_create_ref(B, 1, MemPerms::ReadWrite) else { break };
        assert!(memobj_acquire_ref(A, r).is_ok(), "the parent holds it too");
        memobj_release_all(B);
        azos_sched::shim_copy_domain(key(B), 0);
        held += 1;
    }
    azos_sched::shim_copy_domain(key(B), 0);
    assert_eq!(held, MAX_MEMOBJS_PER_DOMAIN, "the copies' objects count in nobody's share");
    assert!(memobj_create_ref(C, 1, MemPerms::ReadWrite).is_some(), "another program still gets one");
    for tid in [A, B, C] {
        memobj_release_all(tid);
    }
}

/// **Create, fork, exec another program, again and again, fills the first share and no more.** The fork holds what the copy made, so
/// it stays in the share the fork counts in when the copy's exec leaves it.
/// Mutant `memobj-exec-takes-shared`: each round takes its object out, and the loop never ends.
#[test]
fn exec_loop_fills_one_share() {
    let _g = setup();
    let key = |tid| holder_key(tid).unwrap();
    let mut held = 0;
    while held < 2 * MAX_MEMOBJS_PER_DOMAIN {
        azos_sched::shim_copy_domain(key(B), key(A));
        let Some(r) = memobj_create_ref(B, 1, MemPerms::ReadWrite) else { break };
        assert!(memobj_acquire_ref(A, r).is_ok(), "a fork of B, in the same share, holds it");
        azos_sched::shim_copy_domain(key(B), 0);
        memobj_share_moved(key(B));
        memobj_release_all(B);
        held += 1;
    }
    azos_sched::shim_copy_domain(key(B), 0);
    assert_eq!(held, MAX_MEMOBJS_PER_DOMAIN, "an exec took what others hold out of their share");
    for tid in [A, B] {
        memobj_release_all(tid);
    }
}

/// **An exec of another program takes its objects to the new share.** The copies stay in the old one with the room it left.
/// Mutant `memobj-exec-leaves-objects`.
#[test]
fn exec_takes_its_objects_along() {
    let _g = setup();
    let key = |tid| holder_key(tid).unwrap();
    // A is the program that execs, B its copy: here the share they had is named by B.
    azos_sched::shim_copy_domain(key(A), key(B));
    for _ in 0..MAX_MEMOBJS_PER_DOMAIN {
        assert!(memobj_create_ref(A, 1, MemPerms::ReadWrite).is_some());
    }
    assert!(memobj_create_ref(B, 1, MemPerms::ReadWrite).is_none());
    azos_sched::shim_copy_domain(key(A), 0);
    memobj_share_moved(key(A));
    assert!(memobj_create_ref(B, 1, MemPerms::ReadWrite).is_some(), "the old share still pays for what went");
    assert!(memobj_create_ref(A, 1, MemPerms::ReadWrite).is_none(), "nobody pays for it");
    for tid in [A, B] {
        memobj_release_all(tid);
    }
}

/// What the Domains of A, B and C pay: frames, metadata bytes, and pages borrowed.
fn paid() -> ([u32; 3], [u64; 3], [u32; 3]) {
    let meta = |tid| cap_store::kmem_fake::used(holder_key(tid).unwrap(), cap_store::KMEM_MEMOBJ_META);
    ([A, B, C].map(azos_sched::shim_charged), [A, B, C].map(meta), [A, B, C].map(azos_sched::shim_borrowed))
}

const NOBODY: ([u32; 3], [u64; 3], [u32; 3]) = ([0; 3], [0; 3], [0; 3]);

/// A pays for an object of `n` pages it made, and B and C borrow the pages `borrowed`.
fn a_pays(n: usize, borrowed: [u32; 2]) -> ([u32; 3], [u64; 3], [u32; 3]) {
    ([n as u32, 0, 0], [meta_bytes(n), 0, 0], [0, borrowed[0], borrowed[1]])
}

fn borrowed(b: u32, c: u32) -> ([u32; 3], [u64; 3], [u32; 3]) {
    ([0; 3], [0; 3], [0, b, c])
}

/// The ledgers of the three start empty and with no ceiling.
fn accounts() -> std::sync::MutexGuard<'static, ()> {
    let g = setup();
    cap_store::kmem_fake::install();
    for t in [A, B, C] {
        cap_store::kmem_fake::forget(holder_key(t).unwrap());
        azos_sched::shim_set_borrow_limit(t, 0);
        azos_sched::shim_set_limit(t, 0);
    }
    assert_eq!(paid(), NOBODY);
    g
}

/// An object of `n` pages that A made and `readers` chose to use.
fn ring_of_a(n: usize, readers: &[u32]) -> u32 {
    let r = memobj_create_ref(A, n, MemPerms::ReadWrite).expect("create");
    readers.iter().for_each(|&t| assert!(memobj_acquire_ref(t, r).is_ok()));
    r
}

/// **The creator of a ring is killed while the other side reads it.** The reader borrows it from the day it maps it: its
/// mapping, the bytes and its account stay as they were, its own memory is never touched, and its end leaves nothing charged.
/// Mutants `memobj-payer-end-unsettled`, `memobj-borrow-kept`.
#[test]
fn reader_keeps_what_it_borrowed() {
    let _g = accounts();
    let _h = Hooks::install();
    let r = ring_of_a(2, &[B]);
    assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, 2, MapAccess::RW), Ok(true));
    assert_eq!(memobj_note_mapping_ref(B, r, sp(ROOT_B), VA_B, 2, MapAccess::RW), Ok(true));
    cached(r, 1).fill(0xA5);
    assert_eq!(paid(), a_pays(2, [payer::cost(2), 0]));
    in_space(A, ROOT_A, || memobj_release_all(A));
    assert!(memobj_books_ref(r, ROOT_B, VA_B), "the reader keeps its mapping");
    assert!(cached(r, 1).iter().all(|&b| b == 0xA5), "and the bytes");
    assert_eq!(paid(), borrowed(payer::cost(2), 0), "and its account, with nothing in its own budgets");
    in_space(B, ROOT_B, || memobj_release_all(B));
    assert_eq!((paid(), refs(LAYOUT.idx(r))), (NOBODY, None));
}

/// **Ten clients die on purpose, and the server goes on.** Each made a region as large as it may and the server mapped it.
/// The account of borrowed memory refuses the one that does not fit, at the map; no death changes what the server may do.
/// Mutants `memobj-borrow-unbounded`, `memobj-borrow-refusal-keeps-ref`.
#[test]
fn ten_dead_clients_server_works() {
    let _g = accounts();
    azos_sched::shim_set_limit(B, 4);
    azos_sched::shim_set_borrow_limit(B, 6 * payer::cost(2));
    let mut mapped = Vec::new();
    for client in 0..10 {
        let r = ring_of_a(2, &[]);
        match memobj_acquire_ref(B, r) {
            Ok(_) => mapped.push(r),
            Err(e) => assert_eq!((e, mapped.len(), refs(LAYOUT.idx(r))), (MemObjError::Quota, 6, Some(1)), "client {client}"),
        }
        memobj_release_all(A);
        assert_eq!((azos_sched::shim_charged(A), azos_sched::shim_charged(B)), (0, 0), "client {client}");
    }
    assert_eq!((mapped.len(), azos_sched::shim_borrowed(B)), (6, 6 * payer::cost(2)));
    let own = (0..4).map(|_| memobj_create_ref(B, 1, MemPerms::ReadWrite).expect("its own memory")).collect::<Vec<_>>();
    assert!(memobj_create_ref(B, 1, MemPerms::ReadWrite).is_none(), "up to its own limit and no more");
    assert_eq!(memobj_release_ref(B, mapped[0]), Ok(()));
    let r = ring_of_a(2, &[B]);
    assert_eq!(azos_sched::shim_borrowed(B), 6 * payer::cost(2), "what it lets go of makes room for the next: {r}");
    memobj_release_all(A);
    assert_eq!(own.len(), 4);
    memobj_release_all(B);
    assert_eq!(paid(), NOBODY);
}

/// **A reference pushed at a server costs it nothing**, whichever of the two that pushed it ends first: A makes a region, C
/// uses it and moves its reference to B, which never looks. When both ended the region is gone.
/// Mutants `memobj-orphan-stays`, `memobj-gift-unpaid`.
#[test]
fn pushed_region_goes_with_payers() {
    let _g = accounts();
    azos_sched::shim_set_borrow_limit(B, 1);
    for order in [[A, C], [C, A]] {
        let r = ring_of_a(2, &[C]);
        assert!(memobj_move(C, B, r).expect("move").transferred, "the receiver's accounts are not asked");
        assert_eq!(paid(), a_pays(2, [0, 0]), "{order:?}: A pays, so C's loan ended");
        memobj_release_all(order[0]);
        memobj_release_all(order[1]);
        assert_eq!((paid(), refs(LAYOUT.idx(r))), (NOBODY, None), "{order:?}: nobody used it");
    }
    // The creator is gone when the last borrower gives it away.
    let r = ring_of_a(2, &[C]);
    memobj_release_all(A);
    assert!(memobj_move(C, B, r).expect("move").transferred);
    assert_eq!(paid(), borrowed(0, payer::cost(2)), "the loan is C's until somebody takes the region");
    assert_eq!(memobj_acquire_ref(B, r).err(), Some(MemObjError::Quota), "past what B may borrow");
    assert_eq!(refs(LAYOUT.idx(r)), Some(1), "the reference it was given stays");
    memobj_release_all(C);
    assert_eq!((paid(), refs(LAYOUT.idx(r))), (NOBODY, None));
    azos_sched::shim_set_borrow_limit(B, 0);
}

/// A region moved to B is A's to pay until B takes it, and then B's to own.
/// Mutant `memobj-gift-stays-billed`.
#[test]
fn moved_region_paid_when_taken() {
    let _g = accounts();
    let r = ring_of_a(2, &[]);
    assert!(memobj_move(A, B, r).expect("move").transferred);
    assert_eq!((paid(), memobj_owner(LAYOUT.idx(r))), (a_pays(2, [0, 0]), holder_key(A)));
    assert_eq!(memobj_loan_pages(B, r), Ok(payer::cost(2)), "what taking it adds");
    memobj_acquire_ref(B, r).expect("taken");
    assert_eq!((paid(), memobj_owner(LAYOUT.idx(r))), (borrowed(payer::cost(2), 0), holder_key(B)));
    assert_eq!(memobj_loan_pages(B, r), Ok(0));
    memobj_release_all(A);
    assert_eq!(paid(), borrowed(payer::cost(2), 0), "the end of who gave it changes nothing");
    assert!(memobj_move(B, C, r).expect("move").transferred);
    memobj_acquire_ref(C, r).expect("taken");
    assert_eq!((paid(), memobj_owner(LAYOUT.idx(r))), (borrowed(0, payer::cost(2)), holder_key(C)));
    memobj_release_all(C);
    assert_eq!((paid(), refs(LAYOUT.idx(r))), (NOBODY, None));
    memobj_release_all(B);
}

/// A loan that comes back to who gave it away is its own again: with the account full, and counted once.
/// Mutant `memobj-giver-charged-twice`.
#[test]
fn returned_loan_counts_once() {
    let _g = accounts();
    let loan = payer::cost(2);
    let r = ring_of_a(2, &[B]);
    memobj_release_all(A);
    azos_sched::shim_set_borrow_limit(B, loan);
    assert!(memobj_move(B, C, r).expect("move").transferred);
    assert!(memobj_move(C, B, r).expect("sent back unread").transferred);
    assert_eq!((paid(), memobj_loan_pages(B, r)), (borrowed(loan, 0), Ok(0)), "it is B's all the time");
    assert!(memobj_acquire_ref(B, r).is_ok(), "B maps its own region");
    assert_eq!(paid(), borrowed(loan, 0));
    memobj_release_all(B);
    assert_eq!((paid(), refs(LAYOUT.idx(r))), (NOBODY, None));
}

/// A maker that gave its reference away and holds the object again is still who owns it and pays: the receiver borrows it, and
/// owns it only if it takes it after the maker let go. A second receiver takes nothing from the first.
/// Mutant `memobj-gift-robs-owner`.
#[test]
fn owner_that_came_back_stays() {
    let _g = accounts();
    let loan = payer::cost(2);
    let r = ring_of_a(2, &[]);
    assert!(memobj_move(A, B, r).expect("move").transferred);
    memobj_acquire_ref(A, r).expect("another capability named it");
    memobj_acquire_ref(B, r).expect("taken");
    assert_eq!((paid(), memobj_owner(LAYOUT.idx(r))), (a_pays(2, [loan, 0]), holder_key(A)));
    assert!(memobj_move(A, C, r).expect("move").transferred);
    memobj_acquire_ref(B, r).expect("taken again");
    assert_eq!((paid(), memobj_owner(LAYOUT.idx(r))), (borrowed(loan, 0), holder_key(B)));
    memobj_acquire_ref(C, r).expect("taken");
    assert_eq!((paid(), memobj_owner(LAYOUT.idx(r))), (borrowed(loan, loan), holder_key(B)), "B's it stays");
    [A, B, C].map(memobj_release_all);
    assert_eq!((paid(), refs(LAYOUT.idx(r))), (NOBODY, None));
}

/// An object only the kernel still holds is charged to nobody; who takes it then borrows it, and it goes with the last.
/// Mutant `memobj-borrow-after-kernel`.
#[test]
fn kernel_held_region_still_borrowed() {
    let _g = accounts();
    let r = ring_of_a(1, &[]);
    let mut frames = [0usize; 1];
    assert!(memobj_frames_pin(r, &mut frames).is_ok());
    memobj_release_all(A);
    assert_eq!((paid(), memobj_describe_ref(r).map(|d| d.charge_key)), (NOBODY, Ok(0)));
    memobj_acquire_ref(B, r).expect("another capability named it");
    assert_eq!(paid(), borrowed(payer::cost(1), 0));
    memobj_frames_unpin(r);
    memobj_release_all(B);
    assert_eq!((paid(), refs(LAYOUT.idx(r))), (NOBODY, None));
}

/// A buffer registered with a ring keeps the object in the account of who registered it, though it let go of the object and
/// the maker ended: what the kernel holds for a program is that program's. It moves with nobody, and goes with the pin or with
/// the Domain, whichever is first.
/// Mutants `memobj-buffer-pin-unpaid`, `memobj-buffer-released-early`.
#[test]
fn registered_buffer_keeps_the_loan() {
    let _g = accounts();
    let loan = payer::cost(2);
    for ends_first in [false, true] {
        let r = ring_of_a(2, &[B]);
        let key = memobj_buffer_pin(B, r, 1, &mut [0; 1]).expect("the second page");
        assert_eq!(memobj_buffer_pin(B, r, 1, &mut [0; 2]), Err(MemObjError::BadArg), "past the end");
        assert_eq!(memobj_release_holder_ref(B, r), Ok(()), "the program lets go of it");
        memobj_release_all(A);
        assert_eq!(paid(), borrowed(loan, 0), "and goes on borrowing it");
        assert!(!memobj_move(B, C, r).is_ok_and(|m| m.transferred), "what is left is the ring's");
        if ends_first {
            memobj_release_all(B);
            assert_eq!((paid(), refs(LAYOUT.idx(r))), (NOBODY, Some(1)), "a pass still running has its frames");
        }
        memobj_buffer_unpin(r, key);
        assert_eq!((paid(), refs(LAYOUT.idx(r))), (NOBODY, None), "ends first: {ends_first}");
    }
}

static GIVEN: AtomicU32 = AtomicU32::new(0);

fn b_gives_to_c() {
    assert!(memobj_move(B, C, GIVEN.load(Ordering::Relaxed)).expect("move").transferred);
}

fn b_gives_to_a() {
    assert!(memobj_move(B, A, GIVEN.load(Ordering::Relaxed)).expect("move").transferred);
}

/// B, the last that pays for an object, moves it to C while a ring or a clone keeps a reference of B's. B pays with that one, and when it
/// goes C still has the object: B's to pay until C takes it or B ends.
/// Mutant `memobj-kept-loan-not-given`.
#[test]
fn kept_row_hands_loan_on() {
    let _g = accounts();
    let _h = Hooks::install();
    for (what, n) in [("ring buffer", 2), ("shared clone", 2), ("copied clone", 2 * RUN + 1)] {
        for taken in [true, false] {
            let loan = payer::cost(n);
            let r = ring_of_a(n, &[B]);
            memobj_release_all(A);
            GIVEN.store(r, Ordering::Relaxed);
            if what == "ring buffer" {
                let key = memobj_buffer_pin(B, r, 0, &mut [0; 1]).expect(what);
                b_gives_to_c();
                assert_eq!(paid(), borrowed(loan, 0), "{what}: B pays for what it keeps");
                memobj_buffer_unpin(r, key);
            } else {
                if n > RUN {
                    assert_eq!(memobj_note_mapping_ref(B, r, sp(ROOT_B), VA_B, n, MapAccess::RW), Ok(true));
                    *LET_GO.lock() = Some(b_gives_to_c);
                } else {
                    *SHARED.lock() = Some(b_gives_to_c);
                }
                let clone = memobj_clone(B, r, B, MemPerms::ReadOnly).expect(what);
                assert_eq!(memobj_release_ref(B, clone), Ok(()));
            }
            assert_eq!((paid(), refs(LAYOUT.idx(r))), (borrowed(loan, 0), Some(1)), "{what}: C's reference is there, unpaid by C");
            if taken {
                assert!(memobj_acquire_ref(C, r).is_ok());
                assert_eq!(paid(), borrowed(0, loan), "{what}: C took it");
            }
            memobj_release_all(B);
            let left = if taken { (borrowed(0, loan), Some(2)) } else { (NOBODY, None) };
            assert_eq!((paid(), refs(LAYOUT.idx(r))), left, "{what}: B ended, taken: {taken}");
            memobj_release_all(C);
            assert_eq!((paid(), refs(LAYOUT.idx(r))), (NOBODY, None), "{what}");
        }
    }
}

/// **B, the last that pays, moves an object the kernel holds**, for a device or for a clone another Domain is making. When the
/// kernel lets go C still has the object, B's to pay until C takes it or B ends.
/// Mutant `memobj-pin-pays-gift`.
#[test]
fn moved_under_a_kernel_pin() {
    let _g = accounts();
    let _h = Hooks::install();
    let loan = payer::cost(2);
    for taken in [true, false] {
        let r = ring_of_a(2, &[B]);
        memobj_release_all(A);
        assert!(memobj_frames_pin(r, &mut [0; 2]).is_ok());
        assert!(memobj_move(B, C, r).expect("move").transferred);
        assert_eq!(paid(), borrowed(loan, 0), "the kernel pays for nothing");
        memobj_frames_unpin(r);
        assert_eq!((paid(), refs(LAYOUT.idx(r))), (borrowed(loan, 0), Some(1)), "C's reference is there");
        if taken {
            assert!(memobj_acquire_ref(C, r).is_ok());
            assert_eq!(paid(), borrowed(0, loan));
        }
        memobj_release_all(B);
        assert_eq!(refs(LAYOUT.idx(r)), taken.then_some(2), "B ended, taken: {taken}");
        memobj_release_all(C);
        assert_eq!((paid(), refs(LAYOUT.idx(r))), (NOBODY, None));
    }

    // C was given a reference, took nothing, and copies the object B writes. B gives its own away meanwhile.
    let n = 2 * RUN + 1;
    let loan = payer::cost(n);
    let r = ring_of_a(n, &[B]);
    assert!(memobj_move(A, C, r).expect("move").transferred);
    memobj_release_all(A);
    assert_eq!(memobj_note_mapping_ref(B, r, sp(ROOT_B), VA_B, n, MapAccess::RW), Ok(true));
    GIVEN.store(r, Ordering::Relaxed);
    *LET_GO.lock() = Some(b_gives_to_a);
    let clone = memobj_clone(C, r, C, MemPerms::ReadOnly).expect("the frames stay");
    assert_eq!(memobj_release_ref(C, clone), Ok(()));
    assert_eq!((paid(), refs(LAYOUT.idx(r))), (borrowed(loan, 0), Some(2)), "A's and C's are there");
    [B, A, C].map(memobj_release_all);
    assert_eq!((paid(), refs(LAYOUT.idx(r))), (NOBODY, None));
}

/// **B moves an object to C, takes it again by another capability and lets go**, with a buffer of its own in a ring or without:
/// C still has it, B's to pay until C takes it or B ends.
/// Mutant `memobj-retaken-gift-lost`.
#[test]
fn returned_sender_leaves_the_gift() {
    let _g = accounts();
    let loan = payer::cost(2);
    for (buffer, taken) in [(false, true), (false, false), (true, true), (true, false)] {
        let what = format!("buffer: {buffer}, taken: {taken}");
        let r = ring_of_a(2, &[B]);
        memobj_release_all(A);
        let key = buffer.then(|| memobj_buffer_pin(B, r, 0, &mut [0; 1]).expect("the first page"));
        assert!(memobj_move(B, C, r).expect("move").transferred);
        assert!(memobj_acquire_ref(B, r).is_ok());
        assert_eq!(paid(), borrowed(loan, 0), "{what}: counted once");
        assert_eq!(memobj_release_ref(B, r), Ok(()));
        if let Some(key) = key {
            memobj_buffer_unpin(r, key);
        }
        assert_eq!((paid(), refs(LAYOUT.idx(r))), (borrowed(loan, 0), Some(1)), "{what}: C's reference is there");
        if taken {
            assert!(memobj_acquire_ref(C, r).is_ok());
            assert_eq!(paid(), borrowed(0, loan), "{what}");
        }
        memobj_release_all(B);
        assert_eq!(refs(LAYOUT.idx(r)), taken.then_some(2), "{what}: B ended");
        memobj_release_all(C);
        assert_eq!((paid(), refs(LAYOUT.idx(r))), (NOBODY, None), "{what}");
    }
}

/// A loan that came back with nobody waiting for the object is given to nobody: B does not pay for what C gives away later.
/// Mutant `memobj-returned-loan-given`.
#[test]
fn returned_loan_pays_own_only() {
    let _g = accounts();
    let loan = payer::cost(2);
    let r = ring_of_a(2, &[B]);
    memobj_release_all(A);
    assert!(memobj_move(B, C, r).expect("move").transferred);
    assert!(memobj_move(C, B, r).expect("sent back unread").transferred);
    assert!(memobj_acquire_ref(B, r).is_ok());
    assert!(memobj_acquire_ref(C, r).is_ok());
    assert!(memobj_move(C, A, r).expect("move").transferred);
    assert_eq!(paid(), borrowed(loan, 0), "B pays, so C's loan ended");
    assert_eq!(memobj_release_holder_ref(B, r), Ok(()));
    assert_eq!((paid(), refs(LAYOUT.idx(r))), (NOBODY, None), "B let go of all it had");
    [A, B, C].map(memobj_release_all);
}

/// A page being stored when its Domain stops paying is given back once: here, and not by the storm, which is told.
/// Mutant `memobj-store-paid-twice`.
#[test]
fn store_in_flight_settled_once() {
    let _g = accounts();
    let key = holder_key(A).unwrap();
    for stored in [true, false] {
        let spec = MemSpec { attrs: ATTR_SWAPPABLE, ..MemSpec::anon(MemPerms::ReadWrite) };
        let r = memobj_create_spec(A, 2, &spec).expect("create");
        memobj_acquire_ref(B, r).expect("the reader");
        let Take::Frame(frame) = memobj_swap_take(r, 0, key) else { panic!("the page is the storm's") };
        assert_eq!(paid().0, [2, 0, 0], "the storm gives the charge back, later");
        memobj_release_all(A);
        assert_eq!(paid(), borrowed(payer::cost(2), 0));
        if stored {
            assert_eq!(memobj_swap_publish(r, 0, key), Published::OutUnpaid);
            azos_mm::pmm::free_page(azos_mm::addr::PhysAddr::new(frame));
        } else {
            assert!(memobj_swap_put_back(r, 0, frame));
        }
        memobj_release_all(B);
        assert_eq!((paid(), refs(LAYOUT.idx(r)), azos_mm::shim_pages_in_use()), (NOBODY, None, 0), "stored: {stored}");
    }
}

/// An object that ends with a page out gives back what was resident, and its stored pages go with it.
/// Mutant `memobj-end-forgets-out`.
#[test]
fn ended_region_counts_its_out() {
    let _g = accounts();
    let key = holder_key(A).unwrap();
    let spec = MemSpec { attrs: ATTR_SWAPPABLE, ..MemSpec::anon(MemPerms::ReadWrite) };
    let r = memobj_create_spec(A, 2, &spec).expect("create");
    let other = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
    let Take::Frame(frame) = memobj_swap_take(r, 0, key) else { panic!("the page is the storm's") };
    assert_eq!(memobj_swap_publish(r, 0, key), Published::Out);
    azos_mm::pmm::free_page(azos_mm::addr::PhysAddr::new(frame));
    azos_sched::mm_discharge_domain(key, 1);
    assert_eq!(memobj_release_ref(A, r), Ok(()));
    assert_eq!(azos_sched::shim_charged(A), 1, "the other object's page is all that is still charged");
    assert_eq!(memobj_release_ref(A, other), Ok(()));
}

/// A Domain at its quota is refused while another creates, and the release of one of its objects gives it room again.
#[test]
fn domain_quota_frees_on_release() {
    let _g = setup();
    let made: Vec<u32> = (0..MAX_MEMOBJS_PER_DOMAIN).map(|_| memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("under quota")).collect();
    assert_eq!(memobj_create_ref(A, 1, MemPerms::ReadWrite), None, "the Domain itself is over its quota");
    let other = memobj_create_ref(C, 1, MemPerms::ReadWrite).expect("another Domain has its own");
    assert_eq!(memobj_release_ref(A, made[0]), Ok(()));
    let again = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("a release gives the quota back");
    assert_eq!(memobj_create_ref(A, 1, MemPerms::ReadWrite), None, "and only that one");
    memobj_release_all(A);
    memobj_release_all(C);
    assert_eq!((refs(LAYOUT.idx(again)), refs(LAYOUT.idx(other))), (None, None));
}
