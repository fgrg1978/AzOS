// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a live update leaves in the capability table of the Domain that lives through it: the kernel's store, adoption and Domains.

use std::cell::Cell;

use crate::cap::{targets, told, ty, CapHandle, CapPerms, CapTarget};
use crate::cap_store::{self, kmem_fake};
use crate::endpoint;
use azos_sched::swap::{self, task_adopt_domain, Domains};

const A: u32 = 41;
const B: u32 = 42;
const CLIENT: u32 = 43;
const SERVED: u32 = 0x1_0007;
const LOG: u32 = 0x1_0008;

fn world() -> Domains {
    kmem_fake::install();
    endpoint::__endpoint_reset_for_tests();
    Domains::new(&[])
}

fn put<T: CapTarget>(tid: u32, perms: CapPerms, object: u32) -> CapHandle {
    cap_store::grant::<T>(tid, perms, object).expect("room").raw()
}

/// A capability whose handle `tid` is told, as every call that makes or finds one does.
fn made<T: CapTarget>(tid: u32, perms: CapPerms, object: u32) -> CapHandle {
    let h = put::<T>(tid, perms, object);
    assert_ne!(cap_store::seal_handle(tid, h), 0);
    h
}

/// `tid` starts: the endpoint it serves and the one it logs to, which its row grants.
fn serve(tid: u32) -> [CapHandle; 2] {
    swap::spawn(tid, 4, 1);
    [made::<targets::Endpoint>(tid, CapPerms::READ, SERVED), made::<targets::Endpoint>(tid, CapPerms::WRITE, LOG)]
}

fn object(tid: u32, h: CapHandle) -> Option<u32> {
    cap_store::read_table(tid, |t| t.peek_stored(h)).flatten().map(|(_, _, r)| r)
}

fn holds(tid: u32, h: CapHandle) -> bool {
    object(tid, h).is_some()
}

/// `tid` makes an endpoint without a name and is told its handle.
fn anonymous(tid: u32) -> (CapHandle, u32) {
    let h = endpoint::endpoint_create_cap(tid, CapPerms::RW).expect("a slot").raw();
    assert_ne!(cap_store::seal_handle(tid, h), 0);
    (h, object(tid, h).unwrap())
}

/// `new` starts and takes over from `old`, which ends.
fn replaced(old: u32, new: u32, endpoints: usize) {
    serve(new);
    joins(new, old);
    assert_eq!(endpoint::endpoint_handover_begin_all(old, new), Ok(endpoints));
    assert_eq!(endpoint::endpoint_rebind_all(old, new), Ok(endpoints));
    ends(old);
}

/// `new` joins the Domain of `old` with the steps of the kernel's `swap`.
fn joins(new: u32, old: u32) {
    told::keep_for_successor(old, new);
    cap_store::reset(new);
    assert!(task_adopt_domain(new, old).is_some());
}

/// The capability part of an exit, then the accounts' one.
fn ends(tid: u32) {
    cap_store::reset(tid);
    told::close_unreached(tid, endpoint::endpoint_idle, endpoint::endpoint_end_unreached);
    swap::exit(tid);
}

/// Each server makes three things on its way in, beside the old one that still makes its own, and three more while it serves: all six are
/// good for as long as it lives. A call waits with a capability through each swap, which only the successor is told. Mutants
/// `swap-handles-left`, `swap-waiting-closed`.
#[test]
fn hundred_swaps_keep_handles() {
    let _g = crate::harness::serial();
    let _domains = world();
    let seed = serve(A);
    let mut object = 0x2_0000;
    let mut make = |tid| {
        [(); 3].map(|()| {
            object += 1;
            made::<targets::Port>(tid, CapPerms::ALL, object)
        })
    };
    make(A);
    let (mut old, mut new) = (A, B);
    for n in 0..100 {
        make(old);
        let waits = put::<targets::Port>(old, CapPerms::WRITE, 0x9_0000 + n);
        assert_eq!(serve(new), seed, "the same row");
        joins(new, old);
        let early = make(new);
        make(old);
        let own = make(new);
        ends(old);
        assert!(seed.iter().chain(&early).chain(&own).all(|&h| holds(new, h)), "swap {n}");
        assert!(holds(new, waits), "swap {n}: the call that waits lost its capability");
        assert_eq!(cap_store::occupied(new), seed.len() + early.len() + own.len() + 1, "after swap {n}");
        assert_ne!(cap_store::seal_handle(new, waits), 0);
        (old, new) = (new, old);
    }
    ends(old);
}

/// What both servers looked up on their way in stays for the successor, whatever the old one does before it ends. It goes with the
/// first one whose successor does not name it. Mutants `swap-old-takes-back`, `swap-name-kept-for-ever`.
#[test]
fn shared_name_ends_last() {
    let _g = crate::harness::serial();
    let _domains = world();
    let seed = serve(A);
    let found = made::<targets::Endpoint>(A, CapPerms::WRITE, 0x1_0009);
    serve(B);
    assert_eq!(made::<targets::Endpoint>(B, CapPerms::WRITE, 0x1_0009), found);
    joins(B, A);
    cap_store::seal_handle(A, found);
    ends(A);
    assert!(holds(B, found), "the successor names it");
    serve(A);
    joins(A, B);
    ends(B);
    assert!(!holds(A, found), "nobody names it now");
    assert!(seed.iter().all(|&h| holds(A, h)));
    ends(A);
}

/// One handle that names another object for each server is not a name both have. Mutant `swap-any-name-kept`.
#[test]
fn other_object_is_not_shared() {
    let _g = crate::harness::serial();
    let _domains = world();
    serve(A);
    let own = made::<targets::Port>(A, CapPerms::ALL, 0x2_0001);
    serve(B);
    assert_eq!(put::<targets::Port>(B, CapPerms::ALL, 0x2_0002), own);
    joins(B, A);
    ends(A);
    assert!(!holds(B, own));
    ends(B);
}

/// The successor finds what the old server was told, and the old one asks for it again before it ends: it stays while the successor
/// lives. Mutant `swap-found-goes`.
#[test]
fn found_handle_outlives_old() {
    let _g = crate::harness::serial();
    let _domains = world();
    serve(A);
    let own = made::<targets::Port>(A, CapPerms::ALL, 0x2_0001);
    serve(B);
    joins(B, A);
    assert!(told::note(B, own) && told::note(A, own));
    ends(A);
    assert!(holds(B, own), "the successor was told it");
    replaced(B, A, 0);
    assert!(!holds(A, own), "nobody names it now");
    ends(A);
}

/// What is about to be closed is asked again under the lock that closes it. Mutant `swap-close-unasked`.
#[test]
fn close_asks_under_the_lock() {
    let _g = crate::harness::serial();
    let _domains = world();
    serve(A);
    let own = made::<targets::Port>(A, CapPerms::ALL, 0x2_0001);
    assert_eq!(cap_store::close_when(A, own, ty::PORT, |_| false), None);
    assert!(holds(A, own));
    assert!(cap_store::close_when(A, own, ty::PORT, |_| true).is_some());
    ends(A);
}

/// The old server closed what was found before it was told: another one is found. Mutant `swap-found-not-sought`.
#[test]
fn lost_find_looks_again() {
    let _g = crate::harness::serial();
    let _domains = world();
    serve(A);
    let gone = made::<targets::Port>(A, CapPerms::ALL, 0x2_0001);
    let kept = made::<targets::Port>(A, CapPerms::ALL, 0x2_0002);
    let first = Cell::new(true);
    let found = cap_store::found(A, || {
        if !first.replace(false) {
            return Ok::<_, ()>(kept);
        }
        assert!(cap_store::close(A, gone, ty::PORT).is_some());
        Ok(gone)
    });
    assert_eq!(found, Ok(kept));
    ends(A);
}

/// A successor that joined and is stopped takes its own handles and none of the old server's. Mutant `swap-failed-takes-seed`.
#[test]
fn failed_swap_keeps_old_handles() {
    let _g = crate::harness::serial();
    let _domains = world();
    let seed = serve(A);
    let own = made::<targets::Port>(A, CapPerms::ALL, 0x2_0001);
    serve(B);
    joins(B, A);
    let late = made::<targets::Port>(B, CapPerms::ALL, 0x2_0002);
    ends(B);
    assert!(seed.iter().chain([&own]).all(|&h| holds(A, h)), "the old server serves on");
    assert!(!holds(A, late));
    assert_eq!(cap_store::occupied(A), 3);
    ends(A);
}

/// An endpoint the old server made and served went to the successor with its client, and so does the capability to serve it, until a
/// live update finds the client gone. One it only called through is closed. Mutants `swap-served-closed`, `swap-clients-unasked`,
/// `swap-served-forgotten`.
#[test]
fn served_endpoint_stays() {
    let _g = crate::harness::serial();
    let _domains = world();
    serve(A);
    let (served, r) = anonymous(A);
    let called = made::<targets::Endpoint>(A, CapPerms::WRITE, 0x1_000B);
    swap::spawn(CLIENT, 4, 1);
    put::<targets::Endpoint>(CLIENT, CapPerms::RW, r);
    replaced(A, B, 1);
    assert_eq!((holds(B, served), holds(B, called)), (true, false));
    assert_eq!(endpoint::endpoint_owner_ref(r), Ok(B));
    ends(CLIENT);
    assert!(holds(B, served), "asked at the next live update");
    replaced(B, A, 1);
    assert!(!holds(A, served) && endpoint::endpoint_owner_ref(r).is_err());
    ends(A);
}

/// A server that makes an endpoint once per life leaves none behind that nobody can call, however often it is replaced. A name is never
/// ended so. Mutants `swap-unreached-kept`, `swap-unreached-serves-on`, `swap-name-ended`.
#[test]
fn unreached_endpoint_ends() {
    let _g = crate::harness::serial();
    let _domains = world();
    let seed = serve(A);
    let (mut old, mut new) = (A, B);
    let (_, mut r) = anonymous(A);
    for n in 0..40 {
        replaced(old, new, 1);
        assert!(endpoint::endpoint_owner_ref(r).is_err(), "swap {n}: it is still served");
        assert_eq!(cap_store::occupied(new), seed.len(), "after swap {n}");
        r = anonymous(new).1;
        (old, new) = (new, old);
    }
    let named = endpoint::endpoint_named_cap(old, CapPerms::READ, b"told.name").expect("a name").raw();
    assert!(!endpoint::endpoint_idle(object(old, named).unwrap()) && endpoint::endpoint_idle(r));
    ends(old);
    endpoint::__endpoint_reset_for_tests();
}

/// A client closed its last capability while its call was in the endpoint: the swap leaves the endpoint to the successor, which answers,
/// and the next one ends it. Mutant `swap-called-ended`.
#[test]
fn called_endpoint_outlives_swap() {
    let _g = crate::harness::serial();
    let _domains = world();
    serve(A);
    let (served, r) = anonymous(A);
    swap::spawn(CLIENT, 4, 1);
    let through = put::<targets::Endpoint>(CLIENT, CapPerms::WRITE, r);
    endpoint::__set_called_for_tests(Some(r));
    assert!(cap_store::close(CLIENT, through, ty::ENDPOINT).is_some());
    replaced(A, B, 1);
    let kept = (holds(B, served), endpoint::endpoint_owner_ref(r));
    endpoint::__set_called_for_tests(None);
    assert_eq!(kept, (true, Ok(B)), "the call would end unanswered");
    replaced(B, A, 1);
    assert!(!holds(A, served) && endpoint::endpoint_owner_ref(r).is_err(), "answered, and nobody can call");
    ends(CLIENT);
    ends(A);
}

/// The kernel's side, from its source: an exit asks once its own capabilities are closed, and before it lets its endpoints go. Mutant
/// `swap-unreached-unasked`.
#[test]
fn exit_asks_for_unreached() {
    let ipc = include_str!("../../../../crates/core/ipc/src/lib.rs");
    let body = &ipc[ipc.find("\nfn release_all<").expect("the release")..];
    let at = |s: &str| body.find(s).unwrap_or_else(|| panic!("no `{s}`"));
    let asked = at("cap::told::close_unreached(tid, endpoint::endpoint_idle, endpoint::endpoint_end_unreached);");
    assert!(at("cap_store::reset(tid);") < asked && asked < at("endpoint::endpoint_orphan_all(tid)"));
}
