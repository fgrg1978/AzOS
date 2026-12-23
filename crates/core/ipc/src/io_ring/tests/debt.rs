// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the worker owes a ring that was handed to it: what was submitted, and nothing else.

use super::*;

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
    assert!(claim_ring(id).is_some());
    let said = submit(id);
    release_ring(id);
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

/// The urgency the worker was lent for a debt ends with it, also when the owner's own pass paid.
#[test]
fn paid_debt_ends_the_lend() {
    use crate::lend::fake;
    const WORKER_TID: u32 = 77;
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
    assert_eq!(fake::live(), 0, "a lend outlived its debt");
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
