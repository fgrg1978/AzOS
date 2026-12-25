// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `OP_DOMAIN_WAIT`: one entry per child, posted by the worker when the exit path says one ended.

use super::*;

fn wait_for(cap: u32) -> SqEntry {
    tagged(sqe(OP_DOMAIN_WAIT, cap, 0, 0, 0, 0), 0x1000 + cap as u64)
}

/// The child behind `cap` ends with `note` and the exit path tells the rings.
fn ends(cap: u64, note: i32) {
    CHILD_NOTES.lock().unwrap().push((cap, note));
    io_ring_child_ended(OWNER);
}

fn cqe(phys: usize, i: usize) -> (u64, (i32, u32)) {
    // SAFETY: a live ring page of the calling test, read between passes.
    let c = unsafe { (*(phys as *mut IoRing)).cq_entries[i] };
    (c.user_data, done(c))
}

fn posted(phys: usize) -> usize {
    // SAFETY: as above.
    unsafe { (*(phys as *mut IoRing)).cq_tail.load(Ordering::Acquire) as usize }
}

/// Three children waited for with one submit complete as they end, in any order, each with its tag and its note, and
/// with no other submit.
#[test]
fn children_complete_as_they_end() {
    let (_g, id, phys) = setup_unpriv();
    // SAFETY: `phys` is this test's live ring page, used by this thread between passes.
    unsafe {
        for cap in [1, 2, 3] {
            queue(phys, wait_for(cap));
        }
    }
    assert_eq!(io_ring_submit(id), 0);
    assert_eq!(__io_ring_parked_for_tests(id as usize), 3);
    for (i, (cap, note)) in [(2, 7), (3, 0), (1, 0x1800_0001)].into_iter().enumerate() {
        let kicks = KICKS.load(AOrd::SeqCst);
        ends(cap, note);
        assert_eq!(KICKS.load(AOrd::SeqCst), kicks + 1, "the worker is woken");
        assert_eq!(posted(phys), i, "the exit path wrote a completion");
        assert_eq!(io_ring_worker_pass(), 1);
        assert_eq!(cqe(phys, i), (0x1000 + cap, (note, 0)));
    }
    assert_eq!(__io_ring_parked_for_tests(id as usize), 0);
    let kicks = KICKS.load(AOrd::SeqCst);
    io_ring_child_ended(OWNER);
    assert_eq!(KICKS.load(AOrd::SeqCst), kicks, "nobody waits any more");
}

/// A child that has ended completes in the submit; a Domain with no child of the owner is refused.
#[test]
fn ended_child_completes_at_once() {
    let (_g, id, phys) = setup_unpriv();
    CHILD_NOTES.lock().unwrap().push((1, 5));
    // SAFETY: as above.
    let run = |e| unsafe { done(submit_one_cqe(id, phys, e)) };
    assert_eq!(run(wait_for(1)), (5, 0));
    assert_eq!(run(wait_for(NOT_A_CHILD)), (E_NOT_CHILD, CQE_F_REFUSED));
    assert_eq!(run(SqEntry { param1: 1, ..wait_for(1) }), (IO_ERR_INVALID_PARAM, CQE_F_REFUSED), "a field it does not read");
}

/// Another process's child is no news for this ring.
#[test]
fn strangers_child_wakes_nothing() {
    let (_g, id, phys) = setup_unpriv();
    // SAFETY: as above.
    unsafe { queue(phys, wait_for(1)) };
    assert_eq!(io_ring_submit(id), 0);
    io_ring_child_ended(OTHER);
    io_ring_child_ended(0);
    assert_eq!(KICKS.load(AOrd::SeqCst), 0);
    assert_eq!(io_ring_worker_pass(), 0);
}

/// A handle revoked after the wait was armed gives neither the child's note nor its end, and reaps nothing.
#[test]
fn revoked_wait_reaps_nothing() {
    let (_g, id, phys) = setup_unpriv();
    // SAFETY: as above.
    unsafe { queue(phys, wait_for(1)) };
    assert_eq!(io_ring_submit(id), 0);
    SOCK_REVOKED.store(1, AOrd::SeqCst);
    ends(1, 9);
    assert_eq!(io_ring_worker_pass(), 1);
    assert_eq!(cqe(phys, 0), (0x1001, (E_STALE, CQE_F_REFUSED)));
    assert_eq!(*CHILD_NOTES.lock().unwrap(), [(1, 9)], "the notice is still the parent's to take");
}

/// A child that ends between the entry's look and its park is found by the same pass.
#[test]
fn child_ending_while_parking_completes() {
    fn ends_after_the_look(owner: u32, cap: u64) -> Option<OpResult> {
        let r = hook_child_note(owner, cap);
        if r.is_none() {
            ends(cap, 3);
        }
        r
    }
    static OPS_LATE: IoRingOps = IoRingOps { child_note: ends_after_the_look, ..TEST_OPS };
    let (_g, id, phys) = setup_unpriv();
    io_ring_register_ops(&OPS_LATE);
    // SAFETY: as above.
    unsafe { queue(phys, wait_for(1)) };
    let n = io_ring_submit(id);
    io_ring_register_ops(&TEST_OPS);
    assert_eq!((n, KICKS.load(AOrd::SeqCst)), (1, 0), "nobody was told: the pass has to look again");
    assert_eq!(cqe(phys, 0), (0x1001, (3, 0)));
}

/// A child that ends while a pass holds the ring is posted by the release of that pass's claim.
#[test]
fn child_ending_mid_pass_completes() {
    let (_g, id, phys) = setup_unpriv();
    // SAFETY: as above.
    unsafe { queue(phys, wait_for(1)) };
    assert_eq!(io_ring_submit(id), 0);
    let claim = claim_ring(id).expect("a free ring");
    ends(1, 4);
    io_ring_worker_pass();
    assert_eq!(posted(phys), 0, "a second pass wrote the completion queue");
    claim.release(None, false);
    assert_eq!(cqe(phys, 0), (0x1001, (4, 0)));
}

/// A wait for a child that does not end can be withdrawn, and the next ring in the slot hears of no old owner's child.
#[test]
fn child_wait_is_withdrawn() {
    let (_g, id, phys) = setup_unpriv();
    // SAFETY: as above.
    unsafe {
        queue(phys, wait_for(1));
        assert_eq!(io_ring_submit(id), 0);
        queue(phys, sqe(OP_CANCEL, 0x1001, 0, 0, 0, 0));
        assert_eq!(io_ring_submit(id), 2);
        assert_eq!(cqe(phys, 0), (0x1001, (IO_ERR_CANCELED, CQE_F_REFUSED)));
        queue(phys, wait_for(2));
        assert_eq!(io_ring_submit(id), 0);
    }
    assert!(io_ring_destroy(id));
    io_ring_child_ended(OWNER);
    assert_eq!(KICKS.load(AOrd::SeqCst), 0, "the ring that waited is gone");
    assert_eq!(CHILD_WAITERS.load(AOrd::SeqCst), 0, "an exit still looks at every ring");
}

/// With no worker to post it, a poller with a parked wait goes on looking, and its pass completes it. With one it may
/// sleep: the worker posts.
#[test]
fn poller_with_no_worker_looks() {
    static NO_WORKER_OPS: IoRingOps = IoRingOps { handoff_kick: None, ..TEST_OPS };
    let (_g, id, phys, r) = setup_sqpoll();
    IO_RINGS.lock_irqsave()[id as usize].poller_tid = POLLER;
    // SAFETY: as above.
    unsafe { queue(phys, wait_for(1)) };
    assert!(matches!(io_ring_sqpoll_pass(r), SqpollPass::Done { ran: 0, words: false, .. }));
    io_ring_register_ops(&NO_WORKER_OPS);
    let looks = io_ring_sqpoll_pass(r);
    ends(1, 6);
    let last = io_ring_sqpoll_pass(r);
    io_ring_register_ops(&TEST_OPS);
    assert!(matches!(looks, SqpollPass::Done { ran: 0, words: true, .. }), "{looks:?}");
    assert!(matches!(last, SqpollPass::Done { ran: 1, words: false, .. }), "{last:?}");
    assert_eq!(cqe(phys, 0), (0x1001, (6, 0)));
}

static SHARED_PAGE: AtomicUsize = AtomicUsize::new(0);

/// What the owner's submit answers while the worker posts a child's end: it withdraws the wait for child 2 meanwhile.
fn withdraws_during_the_look(owner: u32, cap: u64) -> Option<OpResult> {
    let r = hook_child_note(owner, cap);
    if r.is_some() {
        // SAFETY: the calling test's live ring page, which only this thread writes.
        unsafe { queue(SHARED_PAGE.load(AOrd::SeqCst), tagged(sqe(OP_CANCEL, 0x1002, 0, 0, 0, 0), 7)) };
        assert_eq!(io_ring_submit_ref(OWNER, io_ring_ref(0).expect("live")), Ok(0), "the worker's own pass refused the owner");
    }
    r
}

/// **A submit that meets the worker's pass is not lost.** The worker holds the ring while it posts a child's end; what
/// the owner submits meanwhile is run after it, and no entry the owner only published.
#[test]
fn submit_during_a_post_runs() {
    static OPS_MEET: IoRingOps = IoRingOps { child_note: withdraws_during_the_look, ..TEST_OPS };
    let (_g, id, phys) = setup_unpriv();
    assert_eq!(id, 0);
    SHARED_PAGE.store(phys, AOrd::SeqCst);
    // SAFETY: as above.
    unsafe {
        queue(phys, wait_for(1));
        queue(phys, wait_for(2));
    }
    assert_eq!(io_ring_submit(id), 0);
    io_ring_register_ops(&OPS_MEET);
    ends(1, 9);
    let kicks = KICKS.load(AOrd::SeqCst);
    io_ring_worker_pass();
    io_ring_register_ops(&TEST_OPS);
    assert_eq!((posted(phys), cqe(phys, 0)), (1, (0x1001, (9, 0))));
    assert_eq!(KICKS.load(AOrd::SeqCst), kicks + 1, "nobody was told of the submission");
    // SAFETY: as above.
    unsafe { queue(phys, sqe(OP_NOP, 0, 0, 0, 0, 0)) };
    assert_eq!(io_ring_worker_pass(), 1);
    assert_eq!(cqe(phys, 1), (0x1002, (IO_ERR_CANCELED, CQE_F_REFUSED)));
    assert_eq!(cqe(phys, 2), (7, (1, 0)));
    assert_eq!(posted(phys), 3, "an entry nobody submitted ran");
    assert!(io_ring_destroy(id));
}

/// With no worker to run it, a submit that meets another pass is told to ask again.
#[test]
fn submit_without_worker_is_busy() {
    static NO_WORKER_OPS: IoRingOps = IoRingOps { handoff_kick: None, ..TEST_OPS };
    let (_g, id, phys) = setup_unpriv();
    let r = io_ring_ref(id).expect("live");
    io_ring_register_ops(&NO_WORKER_OPS);
    // SAFETY: as above.
    unsafe { queue(phys, sqe(OP_NOP, 0, 0, 0, 0, 0)) };
    let claim = claim_ring(id).expect("a free ring");
    let met = io_ring_submit_ref(OWNER, r);
    claim.release(None, false);
    let alone = io_ring_submit_ref(OWNER, r);
    io_ring_register_ops(&TEST_OPS);
    assert_eq!((met, alone), (Err(IoRingCapError::Busy), Ok(1)));
}

/// What the pass in flight ran itself is owed no more: the worker is not woken for it.
#[test]
fn pass_pays_its_own_debt() {
    let (_g, id, phys) = setup_unpriv();
    assert_eq!(id, 0);
    // SAFETY: as above.
    unsafe { queue_calls(phys, 1) };
    OWNER_PASS_GAP.set(Some(|| assert_eq!(io_ring_submit_ref(OWNER, io_ring_ref(0).expect("live")), Ok(0))));
    assert_eq!(io_ring_submit_ref(OWNER, io_ring_ref(id).expect("live")), Ok(1));
    OWNER_PASS_GAP.set(None);
    assert_eq!((KICKS.load(AOrd::SeqCst), HANDOFF[0].load(AOrd::SeqCst)), (0, false));
}

/// A pass that hands off the tail it began with does not shorten what a later submit is owed.
#[test]
fn handoff_keeps_the_further_debt() {
    let (_g, id, phys) = setup_unpriv();
    assert_eq!(id, 0);
    SHARED_PAGE.store(phys, AOrd::SeqCst);
    FILE_INLINE.store(false, AOrd::SeqCst);
    // SAFETY: as above.
    unsafe {
        queue_calls(phys, 1);
        queue(phys, sqe(OP_FILE_READ, 7, 0, 8, 0, 0));
    }
    OWNER_PASS_GAP.set(Some(|| {
        // SAFETY: the calling test's live ring page, which only this thread writes.
        unsafe { queue(SHARED_PAGE.load(AOrd::SeqCst), sqe(OP_NOP, 0, 0, 0, 0, 0)) };
        assert_eq!(io_ring_submit_ref(OWNER, io_ring_ref(0).expect("live")), Ok(0));
    }));
    assert_eq!(io_ring_submit_ref(OWNER, io_ring_ref(id).expect("live")), Ok(1));
    OWNER_PASS_GAP.set(None);
    assert_eq!(io_ring_worker_pass(), 1);
    assert_eq!(posted(phys), 3, "the later submission was left behind");
}
