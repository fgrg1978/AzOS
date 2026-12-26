// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the worker owes a ring that was handed to it: what was submitted, and nothing else.

use super::*;

const WORKER_TID: u32 = 77;

/// Counters before each run: a new ring's, and ones that wrap in it, signed and unsigned.
const STARTS: [u32; 4] = [0, u32::MAX, u32::MAX - 1, i32::MAX as u32];

/// Ring 0 of an unprivileged owner, whose four counters stand at `at`.
fn ring_at(at: u32) -> (std::sync::MutexGuard<'static, ()>, u32, *mut IoRing) {
    let (g, id, phys) = setup_unpriv();
    let ring = phys as *mut IoRing;
    SQ_HEAD[id as usize].store(at, AOrd::SeqCst);
    // SAFETY: this test's live ring page, used by this thread between passes.
    unsafe {
        for word in [&(*ring).sq_head, &(*ring).sq_tail, &(*ring).cq_head, &(*ring).cq_tail] {
            word.store(at, AOrd::SeqCst);
        }
    }
    (g, id, ring)
}

fn publish(ring: *mut IoRing, n: u32) {
    // SAFETY: as in `ring_at`.
    unsafe { queue_calls(ring as usize, n) }
}

fn submit(id: u32) -> Result<u32, IoRingCapError> {
    io_ring_submit_ref(OWNER, io_ring_ref(id).expect("live"))
}

/// The owner's submit while another pass holds the ring, which ends right after.
fn submit_meeting_a_pass(id: u32) -> Result<u32, IoRingCapError> {
    let claim = claim_ring(id).expect("a free ring");
    let said = submit(id);
    claim.release(None, false);
    said
}

/// Completions the owner has not read.
fn unread(ring: *mut IoRing) -> u32 {
    // SAFETY: as in `ring_at`.
    unsafe { (*ring).cq_tail.load(AOrd::SeqCst).wrapping_sub((*ring).cq_head.load(AOrd::SeqCst)) }
}

fn read(ring: *mut IoRing, n: u32) {
    // SAFETY: as in `ring_at`.
    unsafe { (*ring).cq_head.fetch_add(n, AOrd::SeqCst) };
}

/// **The worker never runs an entry nobody submitted.** A submit is owed; before the worker comes the owner submits
/// again and its own pass goes past the debt; then it publishes one more. The worker has nothing to run.
#[test]
fn overtaken_debt_runs_nothing() {
    for at in STARTS {
        let (_g, id, ring) = ring_at(at);
        publish(ring, 1);
        assert_eq!(submit_meeting_a_pass(id), Ok(0));
        assert!(HANDOFF[id as usize].load(AOrd::SeqCst), "from {at:#x}: the debt was lost");
        assert_eq!(KICKS.load(AOrd::SeqCst), 1, "from {at:#x}");
        publish(ring, 1);
        assert_eq!(submit(id), Ok(2), "from {at:#x}");
        assert!(!HANDOFF[id as usize].load(AOrd::SeqCst), "from {at:#x}: a paid debt stays");
        publish(ring, 1);
        assert_eq!(io_ring_worker_pass(), 0, "from {at:#x}");
        assert_eq!((unread(ring), CALLS.load(AOrd::SeqCst)), (2, 2), "from {at:#x}: an entry nobody submitted ran");
        assert_eq!(submit(id), Ok(1), "from {at:#x}");
    }
}

/// The pass itself holds the bound: a debt behind the head is no entries, not almost 2^32 of them.
#[test]
fn debt_behind_head_is_empty() {
    for at in STARTS {
        let (_g, id, ring) = ring_at(at);
        HANDOFF_TAIL[id as usize].store(at.wrapping_sub(1), AOrd::SeqCst);
        HANDOFF[id as usize].store(true, AOrd::SeqCst);
        publish(ring, 3);
        assert_eq!(io_ring_worker_pass(), 1);
        assert_eq!((unread(ring), CALLS.load(AOrd::SeqCst)), (0, 0), "from {at:#x}");
    }
}

/// The worker runs an owed submit whole and stops there, wherever the counters wrap.
#[test]
fn owed_submit_runs_to_tail() {
    for at in STARTS {
        let (_g, id, ring) = ring_at(at);
        publish(ring, 3);
        assert_eq!(submit_meeting_a_pass(id), Ok(0));
        publish(ring, 1);
        assert_eq!(io_ring_worker_pass(), 1);
        assert_eq!((unread(ring), CALLS.load(AOrd::SeqCst)), (3, 3), "from {at:#x}");
    }
}

/// A tail far from the head, which only a broken producer writes, is owed what a submit would run of it: one queue.
#[test]
fn far_tail_owes_one_queue() {
    let (_g, id, ring) = ring_at(0);
    // SAFETY: as in `ring_at`.
    unsafe { (*ring).sq_tail.store(0x8000_0005, AOrd::SeqCst) };
    assert_eq!(submit_meeting_a_pass(id), Ok(0));
    assert_eq!(HANDOFF_TAIL[id as usize].load(AOrd::SeqCst), RING_SQ_SIZE as u32);
    assert_eq!(io_ring_worker_pass(), 1);
    assert_eq!(unread(ring), RING_SQ_SIZE as u32);
}

/// **No promise the worker cannot keep.** With the completion queue full a submit that meets another pass is told so,
/// as one that meets none, and nothing is owed. With nothing pending there is nothing to refuse.
#[test]
fn full_queue_is_not_owed() {
    for at in STARTS {
        let (_g, id, ring) = ring_at(at);
        let full = RING_GEOMETRY.cq_entries;
        while unread(ring) < full {
            publish(ring, 1);
            assert_eq!(submit(id), Ok(1));
        }
        assert_eq!(submit_meeting_a_pass(id), Ok(0), "nothing pending");
        publish(ring, 1);
        assert_eq!(submit_meeting_a_pass(id), Err(IoRingCapError::CqFull), "from {at:#x}");
        assert_eq!((HANDOFF[id as usize].load(AOrd::SeqCst), KICKS.load(AOrd::SeqCst)), (false, 0));
        read(ring, 1);
        assert_eq!(submit_meeting_a_pass(id), Ok(0));
        assert_eq!(io_ring_worker_pass(), 1);
        assert_eq!((unread(ring), CALLS.load(AOrd::SeqCst)), (full, full + 1), "from {at:#x}");
    }
}

/// The queue may fill after the answer. The worker then stops as any pass does, its debt ends, and the owner's next
/// submit, after it has read, runs the rest once.
#[test]
fn filled_queue_keeps_the_rest() {
    let (_g, id, ring) = ring_at(0);
    let full = RING_GEOMETRY.cq_entries;
    while unread(ring) < full - 1 {
        publish(ring, 1);
        assert_eq!(submit(id), Ok(1));
    }
    publish(ring, 2);
    assert_eq!(submit_meeting_a_pass(id), Ok(0));
    assert_eq!(io_ring_worker_pass(), 1);
    // SAFETY: as in `ring_at`.
    let behind = unsafe { (*ring).sq_tail.load(AOrd::SeqCst).wrapping_sub((*ring).sq_head.load(AOrd::SeqCst)) };
    assert_eq!((unread(ring), behind), (full, 1), "the owner cannot see what is left");
    assert_eq!(io_ring_worker_pass(), 0);
    read(ring, full);
    assert_eq!(submit(id), Ok(1));
    assert_eq!(CALLS.load(AOrd::SeqCst), full + 1);
}

/// The urgency the worker was lent for a debt ends with it, also when the owner's own pass paid: by the worker, on
/// the pass the hand-off's kick guarantees, never by the submit that paid. A submit that ends the lend may end the one
/// a later hand-off made, or a new owner's in the same slot.
///
/// **Canaries.** End the lend in the claim's release again: the second assertion goes red. Drop the end of
/// `io_ring_worker_pass` that ends the lends it was given: the last one does.
#[test]
fn paid_debt_ends_the_lend() {
    use crate::lend::fake;
    let (_g, id, ring) = ring_at(0);
    fake::install();
    azos_sched::shim_set_current(WORKER_TID, 0);
    assert_eq!(io_ring_worker_pass(), 0, "the first pass tells who the worker is");
    azos_sched::shim_set_current(OWNER, 0x1000);
    fake::set_slot_urge(OWNER as usize, 6);
    publish(ring, 1);
    assert_eq!(submit_meeting_a_pass(id), Ok(0));
    assert_eq!(fake::held_for_ring(WORKER_TID, id as usize), Some(6));
    assert_eq!(submit(id), Ok(1));
    assert_eq!(fake::held_for_ring(WORKER_TID, id as usize), Some(6), "a submit ended the worker's lend");
    azos_sched::shim_set_current(WORKER_TID, 0);
    assert_eq!(io_ring_worker_pass(), 0, "the debt was paid: nothing to run");
    assert_eq!(fake::live(), 0, "a lend outlived its debt");
}

/// A lend for a ring the worker still owes a pass is kept by a worker pass that could not run it.
///
/// **Canary.** End every lend at the end of `io_ring_worker_pass` without asking `worker_done_with`: the assertion
/// goes red.
#[test]
fn owed_ring_keeps_its_lend() {
    use crate::lend::fake;
    let (_g, id, ring) = ring_at(0);
    fake::install();
    azos_sched::shim_set_current(WORKER_TID, 0);
    assert_eq!(io_ring_worker_pass(), 0);
    azos_sched::shim_set_current(OWNER, 0x1000);
    fake::set_slot_urge(OWNER as usize, 6);
    publish(ring, 1);
    let claim = claim_ring(id).expect("a free ring");
    assert_eq!(submit(id), Ok(0));
    kick_for(&TEST_OPS, id, OWNER);
    azos_sched::shim_set_current(WORKER_TID, 0);
    assert_eq!(io_ring_worker_pass(), 0, "the ring is in flight: the worker waits for its release");
    assert_eq!(fake::held_for_ring(WORKER_TID, id as usize), Some(6), "the worker ended a lend it still owes");
    claim.release(None, false);
    assert_eq!(io_ring_worker_pass(), 1);
    assert_eq!(fake::live(), 0);
}

/// Ring 0 of an urgent owner, the worker known and still lent for a debt the owner's own pass has paid.
fn paid_and_lent() -> (std::sync::MutexGuard<'static, ()>, u32, *mut IoRing) {
    use crate::lend::fake;
    let (g, id, ring) = ring_at(0);
    assert_eq!(id, 0);
    fake::install();
    azos_sched::shim_set_current(WORKER_TID, 0);
    assert_eq!(io_ring_worker_pass(), 0);
    azos_sched::shim_set_current(OWNER, 0x1000);
    fake::set_slot_urge(OWNER as usize, 6);
    publish(ring, 1);
    assert_eq!(submit_meeting_a_pass(id), Ok(0));
    assert_eq!(submit(id), Ok(1));
    assert_eq!((fake::held_for_ring(WORKER_TID, id as usize), worker_done_with(0)), (Some(6), true));
    (g, id, ring)
}

/// The page of ring 0.
fn page() -> usize {
    IO_RINGS.lock_irqsave()[0].phys_addr
}

/// The owner of ring 0, on another CPU, submits an entry the worker has to run.
fn owes_a_pass() {
    publish(page() as *mut IoRing, 1);
    assert_eq!(submit_meeting_a_pass(0), Ok(0));
}

/// A child the owner of ring 0 waits for ends.
fn child_ends() {
    // SAFETY: the calling test's live ring page, used by this thread alone.
    unsafe { queue(page(), sqe(OP_DOMAIN_WAIT, 1, 0, 0, 0, 0)) };
    assert_eq!(submit(0), Ok(0));
    CHILD_NOTES.lock().unwrap().push((1, 0));
    io_ring_child_ended(OWNER);
}

/// The owner of ring 0 queues a block request.
fn queues_a_block() {
    // SAFETY: as above.
    unsafe { queue(page(), sqe(OP_BLOCK_READ, 1, 0, 512, 0, 0)) };
    assert_eq!(submit(0), Ok(0));
}

/// **The worker ends no lend made after it looked at the debt.** It found the ring paid; before it ends the lend the
/// owner, on another CPU, owes it again and lends for it. The new lend stands until that debt is paid, whichever of
/// the three debts it is.
#[test]
fn late_lend_stays() {
    use crate::lend::fake;
    let steps: [(&str, fn()); 3] = [("a pass", owes_a_pass), ("a child", child_ends), ("a block", queues_a_block)];
    for (what, owes) in steps {
        if what == "a block" && !azos_limits::IORING_ASYNC { continue; }
        let (_g, id, _) = paid_and_lent();
        grant_dev(OWNER, azos_devif::key::BLOCK, 1, CapPerms::RW);
        UNLEND_GAP.set(Some(owes));
        azos_sched::shim_set_current(WORKER_TID, 0);
        assert_eq!(io_ring_worker_pass(), 0, "{what}: the debt came after the sweeps");
        assert!(!worker_done_with(0), "{what}: the step owed nothing");
        assert_eq!(fake::held_for_ring(WORKER_TID, id as usize), Some(6), "{what}: the worker ended the new lend");
        assert_eq!(io_ring_worker_pass(), 1, "{what}");
        assert_eq!(fake::live(), 0, "{what}: a lend outlived its debt");
    }
}

/// The same at the end of the pass the worker runs for the ring: what the owner submits during it is owed, and the
/// lend its release makes is not the one the pass ends.
#[test]
fn lend_during_pass_stays() {
    use crate::lend::fake;
    let (_g, id, ring) = paid_and_lent();
    publish(ring, 1);
    assert_eq!(submit_meeting_a_pass(id), Ok(0));
    OWNER_PASS_GAP.set(Some(|| {
        publish(page() as *mut IoRing, 1);
        assert_eq!(submit(0), Ok(0), "the worker holds the ring");
    }));
    azos_sched::shim_set_current(WORKER_TID, 0);
    assert_eq!(io_ring_worker_pass(), 1);
    assert!(HANDOFF[0].load(AOrd::SeqCst), "nothing was submitted during the pass");
    assert_eq!(fake::held_for_ring(WORKER_TID, id as usize), Some(6), "the pass ended the lend of the next one");
    assert_eq!(io_ring_worker_pass(), 1);
    assert_eq!((fake::live(), unread(ring)), (0, 3));
}

/// A debt paid between the worker's look and its new lend leaves no lend behind.
#[test]
fn paid_relend_ends() {
    use crate::lend::fake;
    let (_g, _, _) = paid_and_lent();
    UNLEND_GAP.set(Some(owes_a_pass));
    RELEND_GAP.set(Some(|| assert_eq!(submit(0), Ok(1), "the owner's own pass pays")));
    azos_sched::shim_set_current(WORKER_TID, 0);
    assert_eq!(io_ring_worker_pass(), 0);
    assert_eq!(fake::live(), 0, "a lend outlived its debt");
}

/// The worker found the ring in flight and sleeps with its lend. The pass in flight pays the debt: its release wakes
/// the worker, which ends the lend.
#[test]
fn paid_release_wakes_worker() {
    use crate::lend::fake;
    let (_g, id, ring) = paid_and_lent();
    publish(ring, 1);
    assert_eq!(submit_meeting_a_pass(id), Ok(0));
    OWNER_PASS_GAP.set(Some(|| {
        azos_sched::shim_set_current(WORKER_TID, 0);
        assert_eq!(io_ring_worker_pass(), 0, "the ring is in flight");
        azos_sched::shim_set_current(OWNER, 0x1000);
    }));
    let kicks = KICKS.load(AOrd::SeqCst);
    assert_eq!(submit(id), Ok(1));
    assert_eq!(fake::held_for_ring(WORKER_TID, id as usize), Some(6), "a submit ended the worker's lend");
    assert_eq!(KICKS.load(AOrd::SeqCst), kicks + 1, "the worker sleeps with a lend for nothing");
    azos_sched::shim_set_current(WORKER_TID, 0);
    assert_eq!((io_ring_worker_pass(), fake::live()), (0, 0));
}

/// A claim dropped without its release ends as a release does: the ring leaves flight and the debt a submit left
/// during it is settled and kicked.
///
/// **Canary.** Empty `Claim`'s drop: the ring stays in flight.
#[test]
fn dropped_claim_is_released() {
    let (_g, id, ring) = ring_at(0);
    publish(ring, 1);
    let claim = claim_ring(id).expect("a free ring");
    assert_eq!(submit(id), Ok(0));
    drop(claim);
    assert!(!__io_ring_slot_for_tests(id).1, "a dropped claim kept the ring in flight");
    assert_eq!(KICKS.load(AOrd::SeqCst), 1, "the debt left during the claim was not kicked");
    assert_eq!(io_ring_worker_pass(), 1);
    assert_eq!(unread(ring), 1);
}

/// Leave work for the worker without giving it a turn.
fn leave_handoff(id: u32, phys: usize) {
    FILE_INLINE.store(false, AOrd::SeqCst);
    // SAFETY: this test owns the live ring and is its only producer.
    unsafe { queue(phys, sqe(OP_FILE_READ, 7, 0, 8, 0, 0)); }
    assert_eq!(io_ring_submit(id), 0);
    assert!(HANDOFF[id as usize].load(AOrd::SeqCst));
    assert_eq!(HANDOFF_TAIL[id as usize].load(AOrd::SeqCst), 1);
}

/// A ring's pages are freed with the table lock released, whichever way it ends: destroyed, with its owner, or closed
/// under a pass. A large one has many, and the lock holds interrupts off.
#[test]
fn ring_pages_are_freed_unlocked() {
    static FREED: AtomicU32 = AtomicU32::new(0);
    let unlocked = || {
        assert!(IO_RINGS.try_lock_irqsave().is_some(), "freed under the table lock");
        FREED.fetch_add(1, AOrd::SeqCst);
    };
    let (_g, first, _) = setup_unpriv();
    let ways: [(&str, fn(u32)); 3] = [
        ("destroyed", |id| assert!(io_ring_destroy(id))),
        ("the owner's exit", |_| io_ring_release_all(OWNER)),
        ("closed under a pass", |id| {
            let claim = claim_ring(id).expect("a free ring");
            io_ring_release_all(OWNER);
            claim.release(None, false);
        }),
    ];
    let mut id = first;
    for (what, end) in ways {
        FREED.store(0, AOrd::SeqCst);
        FREE_GAP.set(Some(unlocked));
        end(id);
        assert_eq!(FREED.load(AOrd::SeqCst), 1, "{what}: the pages were not freed");
        id = io_ring_create(OWNER as usize).unwrap().0;
    }
}

#[test]
fn reused_ring_has_no_handoff() {
    let (_g, id, phys) = setup_unpriv();
    leave_handoff(id, phys);
    VACATE_GAP.set(Some(|| {
        assert!(IO_RINGS.try_lock_irqsave().is_none(), "vacate raced allocation");
    }));
    assert!(io_ring_destroy(id));
    let (new, phys) = io_ring_create(OTHER as usize).unwrap();
    assert_eq!(new, id);
    // SAFETY: this is the replacement's live page, only the test uses it.
    unsafe { queue(phys, sqe(OP_NOP, 0, 0, 0, 0, 0)); }
    assert_eq!(handoff_sweep(&TEST_OPS), 0, "worker visited the replacement");
    assert_eq!(HANDOFF_TAIL[id as usize].load(AOrd::SeqCst), 0);
    assert_eq!(io_ring_submit(new), 1, "unsubmitted NOP was untouched");
}

#[test]
fn handoff_scan_respects_reuse() {
    let (_g, id, phys) = setup_unpriv();
    assert_eq!(id, 0);
    leave_handoff(id, phys);
    HANDOFF_GAP.set(Some(|| {
        assert!(io_ring_destroy(0));
        let (new, phys) = io_ring_create(OTHER as usize).unwrap();
        assert_eq!(new, 0);
        // SAFETY: this test owns the replacement's live ring page.
        unsafe { queue(phys, sqe(OP_NOP, 0, 0, 0, 0, 0)); }
    }));
    assert_eq!(handoff_sweep(&TEST_OPS), 0);
    assert_eq!(io_ring_submit(id), 1);
}
