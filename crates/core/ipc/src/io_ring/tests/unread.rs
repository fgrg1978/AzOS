// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a ring received stays in its owner's scope until the owner has read past it.

use super::*;
use crate::endpoint::label;
use azos_abi::ipc_msg::{LABEL_AGENT, LABEL_REMOTE};

struct Labels;

impl Drop for Labels {
    fn drop(&mut self) {
        label::__reset_for_tests();
    }
}

/// A ring of OWNER's, which keeps its requests apart or does not.
fn scene(apart: bool) -> (std::sync::MutexGuard<'static, ()>, Labels, u32, usize) {
    let (g, id, phys) = setup_unpriv();
    label::set_apart(OWNER, apart);
    (g, Labels, id, phys)
}

/// A receive on ring `id` that brings bytes labelled `label`.
fn receive(id: u32, phys: usize, label: u32) {
    RECV_LABEL.store(label, AOrd::SeqCst);
    // SAFETY: `phys` is this test's live ring page, no other user (see `queue`).
    unsafe { queue(phys, sqe(OP_NET_RECV, 0x78, 16, 4, 0, 0)) };
    assert_eq!(submit_settled(id), 1);
}

/// OWNER's `cq_head`, `ahead` of the kernel's tail.
fn head_at(phys: usize, ahead: i32) {
    let ring = phys as *mut IoRing;
    // SAFETY: `phys` is this test's live ring page; the words are atomics.
    unsafe { (*ring).cq_head.store((*ring).cq_tail.load(Ordering::Acquire).wrapping_add(ahead as u32), Ordering::Release) };
}

fn slot() -> usize {
    azos_sched::idx_for_tid(OWNER).unwrap()
}

fn held() -> u32 {
    label::effective(OWNER)
}

/// OWNER has not looked at what its ring received: every request it goes on to works on it. Once read, it leaves with
/// the request that read it. Mutants `unread-lost-at-accept`, `unread-lost-at-reply`, `unread-lost-at-request`,
/// `unread-never-let-go`.
#[test]
fn unread_receive_outlives_requests() {
    host_needs!(label::ENABLED, "CONFIG_IPC_LABELS=y");
    let (_g, _l, id, phys) = scene(true);
    receive(id, phys, LABEL_REMOTE);
    assert_eq!(held(), LABEL_REMOTE);
    label::enter_slot(slot(), LABEL_AGENT);
    assert_eq!(held(), LABEL_REMOTE | LABEL_AGENT, "an accept took out what is still on the ring");
    label::leave(OWNER);
    assert_eq!(held(), LABEL_REMOTE, "a reply took it out");
    label::request(OWNER, LABEL_AGENT);
    assert_eq!(held(), LABEL_REMOTE | LABEL_AGENT, "a socket request took it out");

    label::enter(OWNER, LABEL_AGENT);
    head_at(phys, 0);
    assert_eq!(held(), LABEL_REMOTE | LABEL_AGENT, "the request that reads it works on it");
    label::leave(OWNER);
    assert_eq!(held(), 0, "read, and still held in the next request");
    label::enter(OWNER, LABEL_AGENT);
    assert_eq!(held(), LABEL_AGENT);
}

/// A caller's CPU enters the parked server's scope and does not look at the rings: the server does before it parks.
/// Mutant `unread-not-settled`.
#[test]
fn parked_server_let_go_first() {
    host_needs!(label::ENABLED, "CONFIG_IPC_LABELS=y");
    let (_g, _l, id, phys) = scene(true);
    receive(id, phys, LABEL_REMOTE);
    label::settle_slot(slot());
    label::enter_slot(slot(), 0);
    assert_eq!(held(), LABEL_REMOTE, "let go of before it was read");
    label::leave_slot(slot());
    head_at(phys, 0);
    label::settle_slot(slot());
    label::enter_slot(slot(), 0);
    assert_eq!(held(), 0, "the call came in on bytes the server had read before");
}

/// `cq_head` is ring 3's word: one behind the receive, or ahead of what the kernel wrote, says nothing was read. Two
/// receives leave together, with the later. Mutants `unread-head-ahead-believed`, `unread-head-behind-believed`.
#[test]
fn false_head_lets_nothing_go() {
    host_needs!(label::ENABLED, "CONFIG_IPC_LABELS=y");
    let (_g, _l, id, phys) = scene(true);
    receive(id, phys, LABEL_REMOTE);
    receive(id, phys, LABEL_AGENT);
    for ahead in [-2, -1, 1, 2, i32::MAX] {
        head_at(phys, ahead);
        label::leave(OWNER);
        assert_eq!(held(), LABEL_REMOTE | LABEL_AGENT, "a head {ahead} from the tail was believed");
    }
    head_at(phys, 0);
    label::leave(OWNER);
    assert_eq!(held(), 0);
}

/// What OWNER held once it had replied in the middle of a receive.
static MID: AtomicU32 = AtomicU32::new(0);

/// OWNER replies on one CPU while the bytes go into the window on another: the head it has reached is past the receive
/// before, and says nothing of this one. Mutants `unread-coming-ignored`, `unread-never-placed`.
#[test]
fn receive_under_way_is_held() {
    host_needs!(label::ENABLED, "CONFIG_IPC_LABELS=y");
    let (_g, _l, id, phys) = scene(true);
    receive(id, phys, LABEL_AGENT);
    head_at(phys, 0);
    RECV_GAP.set(Some(|| {
        label::leave(OWNER);
        MID.store(label::effective(OWNER), AOrd::SeqCst);
    }));
    receive(id, phys, LABEL_REMOTE);
    assert_eq!(MID.load(AOrd::SeqCst), LABEL_REMOTE | LABEL_AGENT, "the label was let go before the bytes landed");
    label::leave(OWNER);
    assert_eq!(held(), LABEL_REMOTE | LABEL_AGENT);
    head_at(phys, 0);
    label::leave(OWNER);
    assert_eq!(held(), 0, "the receive ended and its label never left");
}

/// A closed ring tells nothing more of what its owner reads, and registered memory outlives it: unread labels stay with
/// the owner for good, also those of a receive still running. Mutants `unread-close-forgets`, `unread-after-close-lost`.
#[test]
fn closed_ring_leaves_unread_labels() {
    host_needs!(label::ENABLED, "CONFIG_IPC_LABELS=y");
    let (_g, _l, id, phys) = scene(true);
    receive(id, phys, LABEL_REMOTE);
    head_at(phys, 0);
    assert!(io_ring_destroy(id));
    label::leave(OWNER);
    assert_eq!(held(), 0, "the owner had read it all");

    let (id, phys) = io_ring_create(OWNER as usize).unwrap();
    receive(id, phys, LABEL_REMOTE);
    assert!(io_ring_destroy(id));
    label::leave(OWNER);
    label::leave(OWNER);
    assert_eq!(held(), LABEL_REMOTE, "closing the ring washed what it had received");

    label::__reset_for_tests();
    label::set_apart(OWNER, true);
    let (id, _) = io_ring_create(OWNER as usize).unwrap();
    left::close(&IO_RINGS.lock_irqsave()[ring_slot(id)]);
    left::arrived(ring_slot(id), OWNER, LABEL_REMOTE);
    label::leave(OWNER);
    label::leave(OWNER);
    assert_eq!(held(), LABEL_REMOTE, "a receive that ended after the close was washed");
}

/// The owner ends in the middle of a receive and another program gets its slot: the ring says nothing of that one.
/// Mutant `unread-outlives-owner`.
#[test]
fn dead_owners_ring_labels_nobody() {
    host_needs!(label::ENABLED, "CONFIG_IPC_LABELS=y");
    let (_g, _l, id, phys) = scene(true);
    MID.store(u32::MAX, AOrd::SeqCst);
    RECV_GAP.set(Some(|| {
        io_ring_release_all(OWNER);
        MID.store(left::unread(azos_sched::idx_for_tid(OWNER).unwrap()), AOrd::SeqCst);
    }));
    RECV_LABEL.store(LABEL_REMOTE, AOrd::SeqCst);
    // SAFETY: `phys` is this test's live ring page, no other user (see `queue`).
    unsafe { queue(phys, sqe(OP_NET_RECV, 0x78, 16, 4, 0, 0)) };
    io_ring_submit(id);
    if azos_limits::IORING_ASYNC {
        io_ring_worker_pass();
    }
    assert_eq!(MID.load(AOrd::SeqCst), 0, "the slot's next task would hold what a dead one's ring received");
}

/// A pass still runs the entries of an owner that has ended. They have the labels it held, and not every label, as what a task nobody
/// knows says has: a live reader of what they send would keep those. Mutant `ended-owner-entry-has-all`.
#[test]
fn ended_owners_entry_keeps_labels() {
    use azos_sched::scheduler::shim_set_exiting;
    host_needs!(label::ENABLED, "CONFIG_IPC_LABELS=y");
    let (_g, _l, id, _) = scene(false);
    label::read(OWNER, LABEL_REMOTE);
    let entry = || left::entry_label(id as usize, OWNER);
    shim_set_exiting(Some(slot()));
    let ends = entry();
    crate::endpoint::endpoint_release_all(OWNER);
    let ended = (entry(), label::outgoing(OWNER, 0));
    shim_set_exiting(None);
    assert_eq!((ends, ended), (LABEL_REMOTE, (LABEL_REMOTE, azos_abi::ipc_msg::LABEL_KNOWN)));
}

/// A call guard holds the scope at one label. A receive during the call, of that same label, is in the scope the guard
/// gives back, and an accept inside the guard works on what is unread.
/// Mutants `unread-hidden-by-guard`, `unread-lost-in-guard`.
#[test]
fn call_guard_keeps_unread_labels() {
    host_needs!(label::ENABLED, "CONFIG_IPC_LABELS=y");
    let (_g, _l, id, phys) = scene(true);
    {
        let _call = label::scope(OWNER, LABEL_REMOTE);
        receive(id, phys, LABEL_REMOTE);
    }
    assert_eq!(held(), LABEL_REMOTE, "the guard took a receive for the call's own label");
    {
        let _call = label::scope(OWNER, LABEL_AGENT);
        label::enter_slot(slot(), 0);
        assert_eq!(held(), LABEL_REMOTE, "the guard hid the ring from an accept");
    }
    assert_eq!(held(), LABEL_REMOTE);
}

/// A program that does not keep its requests apart keeps what it read, off a ring too, to its end.
/// Mutant `unread-frees-plain-owner`.
#[test]
fn plain_owner_keeps_ring_labels() {
    host_needs!(label::ENABLED, "CONFIG_IPC_LABELS=y");
    let (_g, _l, id, phys) = scene(false);
    receive(id, phys, LABEL_REMOTE);
    head_at(phys, 0);
    label::leave(OWNER);
    label::enter(OWNER, 0);
    label::leave(OWNER);
    assert_eq!(held(), LABEL_REMOTE);
}
