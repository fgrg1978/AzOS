// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;

// ── K1 (b)(c): queued writes, a durable fsync, linked entries ─────────

/// Push `sqes` onto the ring and submit once, then the worker's turn
/// ([`submit_settled`]); answers the completions written.
///
/// # Safety
///
/// `phys` is the physical address of a live ring page created by the
/// calling test as ring `id`, and nothing else touches that ring meanwhile.
unsafe fn push_all(id: u32, phys: usize, sqes: &[SqEntry]) -> i32 {
    push_sqes(phys, sqes);
    submit_settled(id)
}

/// [`push_all`] without the worker's turn: answers the submit's own count.
///
/// # Safety
///
/// `phys` is the physical address of a live ring page created by the
/// calling test as ring `id`, and nothing else touches that ring meanwhile.
pub(super) unsafe fn push_all_unsettled(id: u32, phys: usize, sqes: &[SqEntry]) -> i32 {
    push_sqes(phys, sqes);
    io_ring_submit(id)
}

/// Append `sqes` at the SQ tail and publish the new tail.
///
/// # Safety
///
/// `phys` is the physical address of a live ring page created by the
/// calling test, and nothing else touches that ring meanwhile.
unsafe fn push_sqes(phys: usize, sqes: &[SqEntry]) {
    let ring = azos_mm::addr::phys_to_virt(phys) as *mut IoRing;
    let mut tail = (*ring).sq_tail.load(Ordering::Acquire);
    for e in sqes {
        (*ring).sq_entries[(tail as usize) % RING_SQ_SIZE] = *e;
        tail = tail.wrapping_add(1);
    }
    (*ring).sq_tail.store(tail, Ordering::Release);
}

/// Every unread completion, consumed: `(user_data, result, flags)`.
///
/// # Safety
///
/// `phys` is the physical address of a live ring page created by the
/// calling test, and nothing else touches that ring meanwhile.
pub(super) unsafe fn drain(phys: usize) -> Vec<(u64, i32, u32)> {
    let ring = azos_mm::addr::phys_to_virt(phys) as *mut IoRing;
    let mut head = (*ring).cq_head.load(Ordering::Acquire);
    let tail = (*ring).cq_tail.load(Ordering::Acquire);
    let mut out = Vec::new();
    while head != tail {
        let c = (*ring).cq_entries[(head as usize) % RING_CQ_SIZE];
        out.push((c.user_data, c.result, c.flags));
        head = head.wrapping_add(1);
    }
    (*ring).cq_head.store(head, Ordering::Release);
    out
}

fn ent(opcode: u16, cap: u32, flags: u16, ud: u64) -> SqEntry {
    SqEntry { flags, user_data: ud, ..shaped(opcode, cap, 0, 8) }
}

const FILE: u32 = 7;

/// A file write completes QUEUED; an fsync behind it does NOT complete in
/// the submit, and its CQE arrives, DURABLE, only once the flusher has
/// finished, posted from the flush path with no second submit.
///
/// **Canary** `ioring-sync-fsync-canary` (the fsync answers in the
/// submit): red at "no fsync CQE before the flush".
#[test]
fn a_write_is_queued_and_its_fsync_completes_only_after_the_flush() {
    let _g = setup();
    io_ring_register_ops(&TEST_OPS);
    let (id, phys) = io_ring_create(OWNER as usize).unwrap();
    let mut batch = Vec::new();
    for i in 0..4 { batch.push(ent(OP_FILE_WRITE, FILE, 0, i)); }
    batch.push(ent(OP_FSYNC, FILE, 0, 99));
    // SAFETY: `phys` is this test's live ring page, no other user (see `push_all`).
    let n = unsafe { push_all(id, phys, &batch) };
    assert_eq!(n, 4, "the four writes complete in the submit, the fsync does not");
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    let cqes = unsafe { drain(phys) };
    assert_eq!(cqes.len(), 4);
    for (i, c) in cqes.iter().enumerate() {
        assert_eq!(*c, (i as u64, 8, CQE_F_QUEUED), "write {i} completes queued");
    }
    assert!(cqes.iter().all(|c| c.0 != 99), "no fsync CQE before the flush");
    // A second submit with nothing new: still parked.
    assert_eq!(io_ring_submit(id), 0, "the fsync completed before its flush");
    assert_eq!(FLUSH_ASKED.load(AOrd::SeqCst), 1, "the fsync asked for one flush");
    // The flusher finishes: the flush path posts the completion.
    flush_now(false);
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    let cqes = unsafe { drain(phys) };
    assert_eq!(cqes, vec![(99, 0, CQE_F_DURABLE)], "the fsync completes durable from the flush path");
    assert!(io_ring_destroy(id));
}

/// A failed flush completes the fsync with Io and no DURABLE flag.
#[test]
fn a_failed_flush_completes_the_fsync_without_durable() {
    let _g = setup();
    io_ring_register_ops(&TEST_OPS);
    let (id, phys) = io_ring_create(OWNER as usize).unwrap();
    // SAFETY: `phys` is this test's live ring page, no other user (see `push_all`).
    assert_eq!(unsafe { push_all(id, phys, &[ent(OP_FSYNC, FILE, 0, 5)]) }, 0);
    flush_now(true);
    let eio = azos_abi::error::Status::Io.to_syscall_ret() as i32;
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    assert_eq!(unsafe { drain(phys) }, vec![(5, eio, 0)]);
    assert!(io_ring_destroy(id));
}

/// Flags: a refusal is REFUSED only (never QUEUED); a read is neither.
#[test]
fn a_refused_write_is_not_queued_and_a_read_is_not_queued() {
    let _g = setup();
    io_ring_register_ops(&TEST_OPS);
    let (id, phys) = io_ring_create(OWNER as usize).unwrap();
    // SAFETY: `phys` is this test's live ring page, no other user (see `push_all`).
    let n = unsafe {
        push_all(id, phys, &[ent(OP_FILE_WRITE, BAD_CAP, 0, 1), ent(OP_FILE_READ, FILE, 0, 2),
                             ent(OP_FSYNC, BAD_CAP, 0, 3)])
    };
    assert_eq!(n, 3);
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    assert_eq!(unsafe { drain(phys) }, vec![(1, E_STALE, CQE_F_REFUSED), (2, 8, 0), (3, E_STALE, CQE_F_REFUSED)]);
    assert_eq!(FLUSH_ASKED.load(AOrd::SeqCst), 0, "a refused fsync asks for no flush");
    assert!(io_ring_destroy(id));
}

#[test]
fn link_failure_survives_full_cq() {
    let _g = setup();
    io_ring_register_ops(&TEST_OPS);
    for parked in [false, true] {
        let (id, phys) = io_ring_create(OWNER as usize).unwrap();
        let pred = if parked { ent(OP_FSYNC, FILE, SQE_F_LINK, 1) }
                   else { ent(OP_FILE_WRITE, BAD_CAP, SQE_F_LINK, 1) };
        // SAFETY: this test owns the live ring and is its only producer and consumer.
        unsafe {
            for _ in 1..RING_CQ_SIZE {
                assert_eq!(push_all(id, phys, &[ent(OP_NOP, 0, 0, 0)]), 1);
            }
            let n = push_all(id, phys, &[pred, ent(OP_FSYNC, FILE, 0, 2)]);
            if parked {
                assert_eq!(n, 0);
                flush_now(true);
            } else {
                assert_eq!(n, 1);
            }
            let requests = FLUSH_ASKED.load(AOrd::SeqCst);
            assert_eq!(io_ring_submit(id), IO_ERR_CQ_FULL);
            let full = drain(phys);
            assert_eq!(full.len(), RING_CQ_SIZE);
            assert_eq!(full.last().unwrap().0, 1);
            assert!(full.last().unwrap().1 < 0);
            assert_eq!(submit_settled(id), 1);
            assert_eq!(drain(phys), vec![(2, IO_ERR_CANCELED, CQE_F_REFUSED)]);
            assert_eq!(FLUSH_ASKED.load(AOrd::SeqCst), requests);
        }
        assert!(io_ring_destroy(id));
    }
}

/// LINK write -> fsync: a failed write cancels the fsync (no flush is
/// asked); a good one lets it run. Positive control: without LINK the
/// fsync runs after the failed write.
#[test]
fn a_linked_fsync_is_canceled_by_its_failed_write() {
    let _g = setup();
    io_ring_register_ops(&TEST_OPS);
    let (id, phys) = io_ring_create(OWNER as usize).unwrap();
    // SAFETY: `phys` is this test's live ring page, no other user (see `push_all`).
    let n = unsafe { push_all(id, phys, &[ent(OP_FILE_WRITE, BAD_CAP, SQE_F_LINK, 1), ent(OP_FSYNC, FILE, 0, 2)]) };
    assert_eq!(n, 2);
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    assert_eq!(unsafe { drain(phys) }, vec![(1, E_STALE, CQE_F_REFUSED), (2, IO_ERR_CANCELED, CQE_F_REFUSED)]);
    assert_eq!(FLUSH_ASKED.load(AOrd::SeqCst), 0, "a canceled fsync asked for a flush");
    // Control: no LINK, the fsync runs (parks).
    // SAFETY: `phys` is this test's live ring page, no other user (see `push_all`).
    let n = unsafe { push_all(id, phys, &[ent(OP_FILE_WRITE, BAD_CAP, 0, 3), ent(OP_FSYNC, FILE, 0, 4)]) };
    assert_eq!(n, 1);
    assert_eq!(FLUSH_ASKED.load(AOrd::SeqCst), 1);
    // A good linked write: the fsync runs.
    flush_now(false);
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    let _ = unsafe { drain(phys) };
    // SAFETY: `phys` is this test's live ring page, no other user (see `push_all`).
    let n = unsafe { push_all(id, phys, &[ent(OP_FILE_WRITE, FILE, SQE_F_LINK, 5), ent(OP_FSYNC, FILE, 0, 6)]) };
    assert_eq!(n, 1);
    assert_eq!(FLUSH_ASKED.load(AOrd::SeqCst), 2);
    flush_now(false);
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    assert_eq!(unsafe { drain(phys) }, vec![(5, 8, CQE_F_QUEUED), (6, 0, CQE_F_DURABLE)]);
    assert!(io_ring_destroy(id));
}

/// LINK fsync -> write: the parked fsync is a barrier; the write behind it
/// runs only after the flush, and a failed flush cancels it.
#[test]
fn a_linked_fsync_is_a_barrier_for_the_next_entry() {
    let _g = setup();
    io_ring_register_ops(&TEST_OPS);
    let (id, phys) = io_ring_create(OWNER as usize).unwrap();
    // SAFETY: `phys` is this test's live ring page, no other user (see `push_all`).
    let n = unsafe { push_all(id, phys, &[ent(OP_FSYNC, FILE, SQE_F_LINK, 1), ent(OP_FILE_WRITE, FILE, 0, 2)]) };
    assert_eq!(n, 0, "the write ran past its barrier");
    assert!(io_seen().iter().all(|s| !s.2), "the write reached the file before the flush");
    assert_eq!(io_ring_submit(id), 0, "the barrier fell before the flush");
    flush_now(false);
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    assert_eq!(unsafe { drain(phys) }, vec![(1, 0, CQE_F_DURABLE)]);
    assert_eq!(submit_settled(id), 1);
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    assert_eq!(unsafe { drain(phys) }, vec![(2, 8, CQE_F_QUEUED)]);
    // A failed barrier cancels.
    // SAFETY: `phys` is this test's live ring page, no other user (see `push_all`).
    let n = unsafe { push_all(id, phys, &[ent(OP_FSYNC, FILE, SQE_F_LINK, 3), ent(OP_FILE_WRITE, FILE, 0, 4)]) };
    assert_eq!(n, 0);
    flush_now(true);
    assert_eq!(submit_settled(id), 1, "the flush posted the fsync; the submit cancels the write");
    let eio = azos_abi::error::Status::Io.to_syscall_ret() as i32;
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    assert_eq!(unsafe { drain(phys) }, vec![(3, eio, 0), (4, IO_ERR_CANCELED, CQE_F_REFUSED)]);
    assert!(io_ring_destroy(id));
}

/// The flush ends while a pass holds the ring: the claim's release posts.
#[test]
fn a_flush_ending_mid_pass_is_posted_at_the_release() {
    let _g = setup();
    io_ring_register_ops(&TEST_OPS);
    let (id, phys) = io_ring_create(OWNER as usize).unwrap();
    // SAFETY: `phys` is this test's live ring page, no other user (see `push_all`).
    assert_eq!(unsafe { push_all(id, phys, &[ent(OP_FSYNC, FILE, 0, 1)]) }, 0);
    let claim = claim_ring(id).expect("claim");
    assert_eq!((claim.phys(), claim.owner_tid()), (phys, OWNER));
    flush_now(false);
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    assert!(unsafe { drain(phys) }.is_empty(), "posted while another pass held the ring");
    claim.release(None, false);
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    assert_eq!(unsafe { drain(phys) }, vec![(1, 0, CQE_F_DURABLE)]);
    assert!(io_ring_destroy(id));
}

/// The RAM `IORING_MAX_PARKED` and `MAX_IO_RINGS` help texts quote.
#[test]
fn parked_slot_and_ring_state_sizes_match_the_kconfig_help() {
    assert_eq!(core::mem::size_of::<Parked>(), 40);
    if RING_MAX_PARKED == 8 {
        assert_eq!(core::mem::size_of::<ParkedSet>(), 328 + 40 * azos_limits::IORING_ASYNC as usize);
    }
}

// ── K1 hand-off: an RT submitter never runs a file entry ───────────────

/// A real-time submitter's file and fsync entries are HANDED OFF: the
/// submit stops at the first one (running what precedes it), wakes the
/// worker, and the worker's pass runs the rest in SQ order — writes before
/// the fsync, so the fsync's flush covers them — up to the tail that was
/// SUBMITTED, never an entry published after it.
///
/// **Canary.** Make `may_block` always true in `submit_claimed`: the
/// writes run in the submit (`io_seen` non-empty after it).
#[test]
fn an_rt_submitters_file_entries_are_handed_off_to_the_worker_in_order() {
    let _g = setup();
    io_ring_register_ops(&TEST_OPS);
    let (id, phys) = io_ring_create(OWNER as usize).unwrap();
    MAY_BLOCK.store(false, AOrd::SeqCst);
    // SAFETY: `phys` is this test's live ring page, no other user (see `push_all`).
    let n = unsafe {
        push_all(id, phys, &[ent(OP_NOP, 0, 0, 1), ent(OP_FILE_WRITE, FILE, 0, 2), ent(OP_NOP, 0, 0, 3),
                             ent(OP_FILE_WRITE, FILE, SQE_F_LINK, 4), ent(OP_FSYNC, FILE, 0, 5)])
    };
    assert_eq!(n, 1, "only the entry before the first file entry runs in the submit");
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    assert_eq!(unsafe { drain(phys) }, vec![(1, 0, 0)]);
    assert!(io_seen().is_empty(), "an RT submit reached the file layer");
    assert_eq!(KICKS.load(AOrd::SeqCst), 1, "the worker was not woken");
    // Published after the submit, never submitted: not the worker's.
    let ring = azos_mm::addr::phys_to_virt(phys) as *mut IoRing;
    // SAFETY: `phys` and `ring` are this test's live ring page; every access is by the test thread,
    // between passes, and each helper called here states the same contract.
    unsafe {
        let t = (*ring).sq_tail.load(Ordering::Acquire);
        (*ring).sq_entries[(t as usize) % RING_SQ_SIZE] = ent(OP_NOP, 0, 0, 6);
        (*ring).sq_tail.store(t.wrapping_add(1), Ordering::Release);
    }
    assert_eq!(io_ring_worker_pass(), 1);
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    assert_eq!(unsafe { drain(phys) }, vec![(2, 8, CQE_F_QUEUED), (3, 0, 0), (4, 8, CQE_F_QUEUED)]);
    assert_eq!(
        io_seen(),
        vec![(OWNER, FILE as u64, true, 8), (OWNER, FILE as u64, true, 8), (OWNER, FILE as u64, false, 0)],
        "the fsync asked for its flush before the writes it must cover"
    );
    assert_eq!(io_ring_worker_pass(), 0, "a second worker pass with nothing handed off");
    flush_now(false);
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    assert_eq!(unsafe { drain(phys) }, vec![(5, 0, CQE_F_DURABLE)]);
    // The unsubmitted entry runs at the owner's next submit.
    assert_eq!(io_ring_submit(id), 1);
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    assert_eq!(unsafe { drain(phys) }, vec![(6, 0, 0)]);
    assert!(io_ring_destroy(id));
}

/// An RT submitter's READ is handed off too; it completes (its bytes in the
/// ring buffer) from the worker's pass, unflagged.
#[test]
fn an_rt_submitters_read_completes_from_the_worker() {
    let _g = setup();
    io_ring_register_ops(&TEST_OPS);
    let (id, phys) = io_ring_create(OWNER as usize).unwrap();
    MAY_BLOCK.store(false, AOrd::SeqCst);
    // SAFETY: `phys` is this test's live ring page, no other user (see `push_all`).
    assert_eq!(unsafe { push_all(id, phys, &[ent(OP_FILE_READ, FILE, 0, 1)]) }, 0);
    assert!(io_seen().is_empty());
    assert_eq!(io_ring_worker_pass(), 1);
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    assert_eq!(unsafe { drain(phys) }, vec![(1, 8, 0)]);
    assert_eq!(io_seen(), vec![(OWNER, FILE as u64, false, 8)]);
    assert!(io_ring_destroy(id));
}

/// Without Kconfig `IORING_ASYNC` a task that may block keeps the inline
/// path: no hand-off, no wake-up. With it, the file entry of EVERY
/// submitter is the worker's: the submit completes nothing, wakes the
/// worker, and the worker's pass completes the write, queued.
///
/// **Canary.** Drop the `IORING_ASYNC` arm of `needs_worker`: the submit
/// completes the write itself and wakes nobody.
#[test]
fn a_non_rt_submitters_file_entry_goes_to_the_worker_only_with_ioring_async() {
    let _g = setup();
    io_ring_register_ops(&TEST_OPS);
    let (id, phys) = io_ring_create(OWNER as usize).unwrap();
    if azos_limits::IORING_ASYNC {
        // SAFETY: `phys` is this test's live ring page, no other user (see `push_all_unsettled`).
        assert_eq!(unsafe { push_all_unsettled(id, phys, &[ent(OP_FILE_WRITE, FILE, 0, 1)]) }, 0);
        assert!(io_seen().is_empty(), "a submit ran a file entry");
        assert_eq!(KICKS.load(AOrd::SeqCst), 1, "the worker was not woken");
        assert_eq!(io_ring_worker_pass(), 1);
    } else {
        // SAFETY: `phys` is this test's live ring page, no other user (see `push_all_unsettled`).
        assert_eq!(unsafe { push_all_unsettled(id, phys, &[ent(OP_FILE_WRITE, FILE, 0, 1)]) }, 1);
        assert_eq!(KICKS.load(AOrd::SeqCst), 0);
        assert_eq!(io_ring_worker_pass(), 0);
    }
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    assert_eq!(unsafe { drain(phys) }, vec![(1, 8, CQE_F_QUEUED)]);
    assert!(io_ring_destroy(id));
}

/// The worker finds the ring held by another pass: it leaves the hand-off
/// marked, and that claim's release wakes it again; it then runs.
#[test]
fn a_handoff_found_in_flight_is_rerun_after_the_release() {
    let _g = setup();
    io_ring_register_ops(&TEST_OPS);
    let (id, phys) = io_ring_create(OWNER as usize).unwrap();
    MAY_BLOCK.store(false, AOrd::SeqCst);
    // SAFETY: `phys` is this test's live ring page, no other user (see `push_all`).
    assert_eq!(unsafe { push_all(id, phys, &[ent(OP_FILE_WRITE, FILE, 0, 1)]) }, 0);
    assert_eq!(KICKS.load(AOrd::SeqCst), 1);
    let claim = claim_ring(id).expect("claim");
    assert_eq!(io_ring_worker_pass(), 0, "the worker ran a ring another pass held");
    claim.release(None, false);
    assert_eq!(KICKS.load(AOrd::SeqCst), 2, "the release did not wake the worker");
    assert_eq!(io_ring_worker_pass(), 1);
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    assert_eq!(unsafe { drain(phys) }, vec![(1, 8, CQE_F_QUEUED)]);
    assert!(io_ring_destroy(id));
}

/// With no worker the RT submitter's file entry is refused (Again), not
/// run inline; a canceled link behind it stays canceled.
#[test]
fn with_no_worker_an_rt_file_entry_is_refused_not_run() {
    static NO_WORKER_OPS: IoRingOps = IoRingOps { handoff_kick: None, ..TEST_OPS };
    let _g = setup();
    io_ring_register_ops(&NO_WORKER_OPS);
    let (id, phys) = io_ring_create(OWNER as usize).unwrap();
    MAY_BLOCK.store(false, AOrd::SeqCst);
    // SAFETY: `phys` is this test's live ring page, no other user (see `push_all`).
    let n = unsafe { push_all(id, phys, &[ent(OP_FILE_WRITE, FILE, SQE_F_LINK, 1), ent(OP_FSYNC, FILE, 0, 2)]) };
    assert_eq!(n, 2);
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    assert_eq!(unsafe { drain(phys) }, vec![(1, IO_ERR_WOULD_BLOCK, CQE_F_REFUSED), (2, IO_ERR_CANCELED, CQE_F_REFUSED)]);
    assert!(io_seen().is_empty(), "an RT entry ran inline with no worker");
    assert!(io_ring_destroy(id));
}

// ── IORING_ASYNC: block entries are queued requests ───────────────────

/// A block entry: `badge` 1, `len` bytes at the data-buffer offset `off`,
/// partition-relative sector `sector`.
pub(super) fn blk(op: u16, off: u32, len: u32, sector: u16, flags: u16, ud: u64) -> SqEntry {
    SqEntry { opcode: op, flags, param0: 1, param1: off, param2: len, addr: sector, reg: 0, param3: 0, user_data: ud }
}

/// A ring of a kernel owner (no capability stands in the way), with the
/// test's block layer queueing.
pub(super) fn block_ring() -> (std::sync::MutexGuard<'static, ()>, u32, usize) {
    let g = setup();
    io_ring_register_ops(&TEST_OPS);
    let (id, phys) = io_ring_create(OWNER as usize).unwrap();
    (g, id, phys)
}

pub(super) fn slot_of(id: u32) -> usize {
    ring_slot(id)
}

/// **A block write is QUEUED by the submit, not run.** The submit completes
/// nothing, starts no request of its own (only queues one, with the bytes
/// the window held), wakes the worker; the worker's pass starts it, and the
/// completion is posted `CQE_F_QUEUED` (on the device, not durable) with
/// the length, from the worker and not from a later submit.
///
/// **Canaries.** Remove the `IORING_ASYNC` arm from `needs_worker` and the
/// queue branch from `dispatch_block`: the write runs in the submit
/// (`BLOCK_INLINE` is 1, the submit returns 1). Complete a polled write
/// with `0` flags: the flag assertion goes red.
#[test]
fn a_block_write_is_queued_by_the_submit_and_completes_queued_from_the_worker() {
    host_needs!(azos_limits::IORING_ASYNC, "CONFIG_IORING_ASYNC=y");
    let (_g, id, phys) = block_ring();
    let ring = azos_mm::addr::phys_to_virt(phys) as *mut IoRing;
    // SAFETY: `ring` is this test's live ring page; no pass runs while the data buffer is accessed.
    unsafe { (&mut (*ring).data_buf)[512..1024].fill(0xAB) };
    // SAFETY: `phys` is this test's live ring page, no other user (see `push_all_unsettled`).
    let n = unsafe { push_all_unsettled(id, phys, &[blk(OP_BLOCK_WRITE, 512, 512, 3, 0, 7)]) };
    assert_eq!(n, 0, "the submit completed a block write");
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    assert!(unsafe { drain(phys) }.is_empty());
    assert_eq!(BLOCK_INLINE.load(AOrd::SeqCst), 0, "the write ran in the submit");
    assert_eq!(BLOCK_SERVICED.load(AOrd::SeqCst), 0, "the submit did the worker's turn");
    assert_eq!(KICKS.load(AOrd::SeqCst), 1, "the worker was not woken");
    assert_eq!(__io_ring_parked_for_tests(slot_of(id)), 1);
    assert_eq!(block_seen(), vec![(1, true, 3, 512)]);
    let reqs = block_reqs();
    assert_eq!(reqs.len(), 1);
    assert_eq!((reqs[0].write, reqs[0].len, reqs[0].state), (true, 512, Q));
    assert_eq!(reqs[0].data, vec![0xAB; 512], "the bytes are taken at the submit");

    assert!(io_ring_worker_pass() >= 1);
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    assert_eq!(unsafe { drain(phys) }, vec![(7, 512, CQE_F_QUEUED)]);
    assert_eq!(__io_ring_parked_for_tests(slot_of(id)), 0);
    assert!(block_reqs().is_empty(), "the request was not collected");
    assert!(io_ring_destroy(id));
}

/// A block read completes with its bytes in the entry's window and neither
/// flag set; the rest of the buffer is untouched.
#[test]
fn a_block_read_lands_in_its_window_when_the_worker_posts_it() {
    host_needs!(azos_limits::IORING_ASYNC, "CONFIG_IORING_ASYNC=y");
    let (_g, id, phys) = block_ring();
    let ring = azos_mm::addr::phys_to_virt(phys) as *mut IoRing;
    // SAFETY: `ring` is this test's live ring page; no pass runs while the data buffer is accessed.
    unsafe { (&mut (*ring).data_buf).fill(0x11) };
    // SAFETY: `phys` is this test's live ring page, no other user (see `push_all_unsettled`).
    assert_eq!(unsafe { push_all_unsettled(id, phys, &[blk(OP_BLOCK_READ, 1024, 1024, 0, 0, 9)]) }, 0);
    // SAFETY: `ring` is this test's live ring page; no pass runs while the data buffer is accessed.
    assert!(unsafe { (&(*ring).data_buf).iter().all(|b| *b == 0x11) }, "the submit touched the window");
    io_ring_worker_pass();
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    assert_eq!(unsafe { drain(phys) }, vec![(9, 1024, 0)]);
    let want = pattern(1);
    // SAFETY: `phys` and `ring` are this test's live ring page; every access is by the test thread,
    // between passes, and each helper called here states the same contract.
    unsafe {
        assert!((&(*ring).data_buf)[1024..2048].iter().all(|b| *b == want));
        assert!((&(*ring).data_buf)[..1024].iter().all(|b| *b == 0x11), "bytes outside the window moved");
    }
    assert!(io_ring_destroy(id));
}

/// A request the device failed completes with `Io` and no flag: the
/// operation ran, it did not fail to be admitted.
#[test]
fn a_failed_block_request_completes_eio_without_the_refused_flag() {
    host_needs!(azos_limits::IORING_ASYNC, "CONFIG_IORING_ASYNC=y");
    let (_g, id, phys) = block_ring();
    BLOCK_FAILS.store(true, AOrd::SeqCst);
    // SAFETY: `phys` is this test's live ring page, no other user (see `push_all_unsettled`).
    assert_eq!(unsafe { push_all_unsettled(id, phys, &[blk(OP_BLOCK_WRITE, 0, 512, 0, 0, 1)]) }, 0);
    io_ring_worker_pass();
    let eio = azos_abi::error::Status::Io.to_syscall_ret() as i32;
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    assert_eq!(unsafe { drain(phys) }, vec![(1, eio, 0)]);
    assert!(io_ring_destroy(id));
}

/// A block entry is held to the pass's deadline: one already behind is refused
/// at the submit and queues nothing, one ahead goes with the request, and a
/// request that never started for it completes refused.
///
/// **Canary** `ring-deadline-canary`: the pass reads no deadline, and the late
/// entry is queued.
#[test]
fn a_block_entry_past_the_pass_deadline_never_starts() {
    host_needs!(azos_limits::IPC_DEADLINE_CHAIN, "CONFIG_IPC_DEADLINE_CHAIN=y");
    let (_g, id, phys) = block_ring();
    let ring = azos_mm::addr::phys_to_virt(phys) as *mut IoRing;
    let late = (1, IO_ERR_DEADLINE, CQE_F_REFUSED);
    NOW_NS.store(50, AOrd::SeqCst);
    // SAFETY: `ring` is this test's live ring page, no other user.
    unsafe { (*ring).deadline.store(50, Ordering::Release) };
    for op in [OP_BLOCK_READ, OP_BLOCK_WRITE] {
        // SAFETY: `phys` is this test's live ring page, no other user (see `push_all_unsettled`, `drain`).
        assert_eq!(unsafe { push_all_unsettled(id, phys, &[blk(op, 0, 512, 0, 0, 1)]) }, 1);
        // SAFETY: as above.
        assert_eq!(unsafe { drain(phys) }, vec![late]);
    }
    assert!(block_seen().is_empty(), "a late entry reached the block layer");
    if azos_limits::IORING_ASYNC {
        for (word, fails, want) in [(51, false, (1, 512, 0)), (0, false, (1, 512, 0)), (60, true, late)] {
            BLOCK_FAILS.store(fails, AOrd::SeqCst);
            BLOCK_LATE.store(fails, AOrd::SeqCst);
            // SAFETY: as above.
            unsafe { (*ring).deadline.store(word, Ordering::Release) };
            // SAFETY: as above.
            assert_eq!(unsafe { push_all_unsettled(id, phys, &[blk(OP_BLOCK_READ, 0, 512, 0, 0, 1)]) }, 0);
            io_ring_worker_pass();
            // SAFETY: as above.
            assert_eq!(unsafe { drain(phys) }, vec![want], "deadline {word}");
        }
        assert_eq!(*BLOCK_DUE.lock().unwrap(), [51, 0, 60]);
    }
    assert!(io_ring_destroy(id));
}

/// A run the layer refuses completes at the submit, refused, parking nothing.
#[test]
fn a_refused_block_run_completes_refused_and_parks_nothing() {
    host_needs!(azos_limits::IORING_ASYNC, "CONFIG_IORING_ASYNC=y");
    let (_g, id, phys) = block_ring();
    BLOCK_MODE.store(2, AOrd::SeqCst);
    // SAFETY: `phys` is this test's live ring page, no other user (see `push_all_unsettled`).
    assert_eq!(unsafe { push_all_unsettled(id, phys, &[blk(OP_BLOCK_READ, 0, 512, 0, 0, 1)]) }, 1);
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    assert_eq!(unsafe { drain(phys) }, vec![(1, IO_ERR_PERM, CQE_F_REFUSED)]);
    assert_eq!(__io_ring_parked_for_tests(slot_of(id)), 0);
    assert!(block_reqs().is_empty());
    assert!(io_ring_destroy(id));
}

/// A run the layer never takes (a board whose disk is not behind the layer, a
/// run longer than one command) waits its turn: no submit runs
/// it, whoever submits, and the worker does. Without Kconfig `IORING_ASYNC` a
/// task that may block runs it in its submit.
#[test]
fn unqueued_block_run_waits_for_worker() {
    for may_block in [true, false] {
        let (_g, id, phys) = block_ring();
        MAY_BLOCK.store(may_block, AOrd::SeqCst);
        BLOCK_MODE.store(1, AOrd::SeqCst);
        // SAFETY: `phys` is this test's live ring page, no other user (see `push_all_unsettled`).
        let n = unsafe { push_all_unsettled(id, phys, &[blk(OP_BLOCK_WRITE, 0, 512, 5, 0, 1)]) };
        let inline = u32::from(may_block && !azos_limits::IORING_ASYNC);
        assert_eq!(n, inline as i32, "may_block {may_block}");
        assert_eq!(BLOCK_INLINE.load(AOrd::SeqCst), inline, "the submit waited for the device (may_block {may_block})");
        assert_eq!(KICKS.load(AOrd::SeqCst), 1 - inline, "the worker was not woken (may_block {may_block})");
        io_ring_worker_pass();
        // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
        assert_eq!(unsafe { drain(phys) }, vec![(1, 512, 0)]);
        assert_eq!(BLOCK_INLINE.load(AOrd::SeqCst), 1);
        assert!(io_ring_destroy(id));
    }
}

/// The queue has room again when the worker reaches the entry: it is queued
/// then, and completes as any queued write.
#[test]
fn unqueued_block_run_queues_once_there_is_room() {
    host_needs!(azos_limits::IORING_ASYNC, "CONFIG_IORING_ASYNC=y");
    let (_g, id, phys) = block_ring();
    BLOCK_ROOM.store(0, AOrd::SeqCst);
    // SAFETY: `phys` is this test's live ring page, no other user (see `push_all_unsettled`).
    assert_eq!(unsafe { push_all_unsettled(id, phys, &[blk(OP_BLOCK_WRITE, 0, 512, 5, 0, 1)]) }, 0);
    BLOCK_ROOM.store(1, AOrd::SeqCst);
    io_ring_worker_pass();
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    assert_eq!(unsafe { drain(phys) }, vec![(1, 512, CQE_F_QUEUED)]);
    assert_eq!(BLOCK_INLINE.load(AOrd::SeqCst), 0);
    assert!(io_ring_destroy(id));
}

/// Block writes at `sectors`, each tagged with its sector.
fn writes(sectors: &[u16]) -> Vec<SqEntry> {
    sectors.iter().map(|&s| blk(OP_BLOCK_WRITE, 0, 512, s, 0, s as u64)).collect()
}

/// The sectors whose requests were queued, in order.
fn queued_sectors() -> Vec<u64> {
    block_seen().iter().map(|r| r.2).collect()
}

/// The ring of [`block_ring`] and another owner's.
fn two_rings() -> (std::sync::MutexGuard<'static, ()>, (u32, usize), (u32, usize)) {
    let (g, id, phys) = block_ring();
    (g, (id, phys), io_ring_create(OTHER as usize).unwrap())
}

/// **A ring that fills the request queue holds up no other ring.** While the device keeps the queue full, the worker
/// runs the other ring's file entry and does not wait for the disk itself. The entry with no slot stays where it is,
/// and what is behind it too; once a request ends it is queued, once, and the ring completes in full.
#[test]
fn full_queue_spares_other_rings() {
    host_needs!(azos_limits::IORING_ASYNC, "CONFIG_IORING_ASYNC=y");
    let (_g, (full, full_phys), (other, other_phys)) = two_rings();
    BLOCK_ROOM.store(1, AOrd::SeqCst);
    BLOCK_HOLD.store(true, AOrd::SeqCst);
    let mut batch = writes(&[1, 2]);
    batch.push(ent(OP_NOP, 0, 0, 3));
    // SAFETY: both pages are this test's live rings, with no other user (see `push_all_unsettled`, `drain`).
    unsafe {
        assert_eq!(push_all_unsettled(full, full_phys, &batch), 0);
        assert_eq!(push_all_unsettled(other, other_phys, &[ent(OP_FILE_WRITE, FILE, 0, 9)]), 0);
        for turn in 0..2 {
            BLOCK_LOOKS.store(3, AOrd::SeqCst);
            io_ring_worker_pass();
            assert_eq!(BLOCK_LOOKS.load(AOrd::SeqCst), 0, "turn {turn}: the worker stopped looking for a slot");
            assert_eq!(BLOCK_INLINE.load(AOrd::SeqCst), 0, "turn {turn}: the worker waited for the disk");
            assert!(drain(full_phys).is_empty(), "turn {turn}: an entry behind the one that waits ran");
        }
        assert_eq!(drain(other_phys), vec![(9, 8, CQE_F_QUEUED)], "the other ring's file entry waited");
        assert_eq!(queued_sectors(), vec![1]);

        BLOCK_HOLD.store(false, AOrd::SeqCst);
        io_ring_worker_pass();
        assert_eq!(queued_sectors(), vec![1, 2], "lost, or run twice");
        let mut done = drain(full_phys);
        assert_eq!(done[0].0, 1);
        done.sort();
        assert_eq!(done, vec![(1, 512, CQE_F_QUEUED), (2, 512, CQE_F_QUEUED), (3, 0, 0)]);
    }
    assert_eq!(BLOCK_INLINE.load(AOrd::SeqCst), 0);
    assert!(worker_done_with(slot_of(full)));
    assert!(io_ring_destroy(full) && io_ring_destroy(other));
}

/// Two rings that wait for the same queue get its slots by turns, not the lower slot all of them.
#[test]
fn held_rings_take_turns() {
    host_needs!(azos_limits::IORING_ASYNC, "CONFIG_IORING_ASYNC=y");
    let (_g, (a, a_phys), (b, b_phys)) = two_rings();
    BLOCK_ROOM.store(1, AOrd::SeqCst);
    // SAFETY: both pages are this test's live rings, with no other user (see `push_all_unsettled`).
    unsafe {
        assert_eq!(push_all_unsettled(a, a_phys, &writes(&[1, 2, 3])), 0);
        assert_eq!(push_all_unsettled(b, b_phys, &writes(&[11, 12])), 0);
    }
    io_ring_worker_pass();
    assert_eq!(queued_sectors(), vec![1, 2, 11, 3, 12]);
    assert!(io_ring_destroy(a) && io_ring_destroy(b));
}

/// A slot that frees goes to the entry that waits for it, not to a submit that comes later.
#[test]
fn submit_never_overtakes_held_entry() {
    host_needs!(azos_limits::IORING_ASYNC, "CONFIG_IORING_ASYNC=y");
    let (_g, (a, a_phys), (b, b_phys)) = two_rings();
    BLOCK_ROOM.store(1, AOrd::SeqCst);
    BLOCK_HOLD.store(true, AOrd::SeqCst);
    // SAFETY: both pages are this test's live rings, with no other user (see `push_all_unsettled`).
    unsafe {
        assert_eq!(push_all_unsettled(a, a_phys, &writes(&[1, 2])), 0);
        io_ring_worker_pass();
        BLOCK_ROOM.store(2, AOrd::SeqCst);
        assert_eq!(push_all_unsettled(b, b_phys, &writes(&[11])), 0);
        assert_eq!(queued_sectors(), vec![1], "the submit took the slot");
        BLOCK_HOLD.store(false, AOrd::SeqCst);
        io_ring_worker_pass();
        assert_eq!(queued_sectors(), vec![1, 2, 11]);
        // Nothing waits any more: a submit queues its own.
        assert_eq!(push_all_unsettled(b, b_phys, &writes(&[12])), 0);
        assert_eq!(queued_sectors(), vec![1, 2, 11, 12]);
    }
    assert!(io_ring_destroy(a) && io_ring_destroy(b));
}

/// A ring that ends while its entry waits takes the entry with it: the worker runs nothing of it, waits for nothing on
/// its account, and the next ring in the slot owes nothing.
#[test]
fn held_entry_dies_with_ring() {
    host_needs!(azos_limits::IORING_ASYNC, "CONFIG_IORING_ASYNC=y");
    for exits in [false, true] {
        let (_g, id, phys) = block_ring();
        BLOCK_ROOM.store(1, AOrd::SeqCst);
        BLOCK_HOLD.store(true, AOrd::SeqCst);
        // SAFETY: `phys` is this test's live ring page, no other user (see `push_all_unsettled`).
        assert_eq!(unsafe { push_all_unsettled(id, phys, &writes(&[1, 2])) }, 0);
        io_ring_worker_pass();
        assert!(WAITED[slot_of(id)].load(AOrd::SeqCst) != 0);
        if exits { io_ring_release_all(OWNER) } else { assert!(io_ring_destroy(id)) }
        assert_eq!(WAITED[slot_of(id)].load(AOrd::SeqCst), 0);
        BLOCK_HOLD.store(false, AOrd::SeqCst);
        let (next, _) = io_ring_create(OWNER as usize).unwrap();
        assert_eq!((next, io_ring_worker_pass()), (id, 0));
        assert_eq!(queued_sectors(), vec![1], "an entry of a ring that ended ran");
        assert!(io_ring_destroy(next));
    }
}

/// A real-time owner's block entries are refused at the submit, whoever
/// runs the pass: nothing is queued, handed off or run, and the worker has
/// nothing to do. The same entries of a non-real-time owner are queued.
///
/// **Canary** `ioring-block-gate-skipped-canary`: the gate is not asked, and
/// the owner's entries are queued.
#[test]
fn rt_owner_block_entries_refused() {
    host_needs!(azos_limits::IORING_ASYNC, "CONFIG_IORING_ASYNC=y");
    let (_g, id, phys) = block_ring();
    RT_OWNER.store(true, AOrd::SeqCst);
    MAY_BLOCK.store(false, AOrd::SeqCst);
    // SAFETY: `phys` is this test's live ring page, no other user (see `push_all`).
    let n = unsafe {
        push_all_unsettled(id, phys, &[blk(OP_BLOCK_WRITE, 0, 512, 1, 0, 1), blk(OP_BLOCK_READ, 512, 512, 2, 0, 2)])
    };
    assert_eq!(n, 2, "the entries were not completed at the submit");
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    assert_eq!(unsafe { drain(phys) }, vec![(1, RT_REFUSED, CQE_F_REFUSED), (2, RT_REFUSED, CQE_F_REFUSED)]);
    assert_eq!(*GATE_ASKED.lock().unwrap(), vec![(true, 1), (false, 2)]);
    assert!(block_seen().is_empty(), "an entry reached the block layer");
    assert_eq!(BLOCK_INLINE.load(AOrd::SeqCst), 0);
    assert_eq!(__io_ring_parked_for_tests(slot_of(id)), 0);
    assert_eq!(KICKS.load(AOrd::SeqCst), 0, "the worker was woken for a refused entry");
    assert!(io_ring_destroy(id));
}

/// With the owner not real-time the same entries queue and the worker's pass
/// starts them and posts them.
#[test]
fn fair_owner_queues_block_entries() {
    host_needs!(azos_limits::IORING_ASYNC, "CONFIG_IORING_ASYNC=y");
    let (_g, id, phys) = block_ring();
    // SAFETY: `phys` is this test's live ring page, no other user (see `push_all`).
    let n = unsafe {
        push_all_unsettled(id, phys, &[blk(OP_BLOCK_WRITE, 0, 512, 1, 0, 1), blk(OP_BLOCK_READ, 512, 512, 2, 0, 2)])
    };
    assert_eq!(n, 0);
    assert_eq!(block_seen(), vec![(1, true, 1, 512), (1, false, 2, 512)]);
    assert_eq!(__io_ring_parked_for_tests(slot_of(id)), 2);
    assert_eq!(*GATE_ASKED.lock().unwrap(), vec![(true, 1), (false, 2)], "the gate was not asked");
    assert!(io_ring_worker_pass() >= 1);
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    let mut got = unsafe { drain(phys) };
    got.sort();
    assert_eq!(got, vec![(1, 512, CQE_F_QUEUED), (2, 512, 0)]);
    assert!(io_ring_destroy(id));
}

/// A READ of sectors the write-back cache holds unwritten
/// ([`BlockStart::Dirty`]) is not run by a submit, whoever submits it: the
/// submit queues nothing, starts nothing and waits for nothing, the worker
/// is woken, and the worker's pass runs the synchronous `block_io` (which
/// writes the cache back first) and posts the answer. A write beside it is
/// queued as usual.
///
/// **Canary.** Hand it off in the worker's own pass too: the worker never
/// runs it.
#[test]
fn a_block_read_the_write_back_cache_holds_goes_to_the_worker_not_the_submit() {
    host_needs!(azos_limits::IORING_ASYNC, "CONFIG_IORING_ASYNC=y");
    for may_block in [true, false] {
        let (_g, id, phys) = block_ring();
        MAY_BLOCK.store(may_block, AOrd::SeqCst);
        BLOCK_MODE.store(3, AOrd::SeqCst);
        // SAFETY: `phys` is this test's live ring page, no other user (see `push_all`).
        let n = unsafe {
            push_all_unsettled(id, phys, &[blk(OP_BLOCK_WRITE, 0, 512, 1, 0, 1), blk(OP_BLOCK_READ, 512, 512, 2, 0, 2)])
        };
        assert_eq!(n, 0, "the submit completed an entry (may_block {may_block})");
        assert_eq!(BLOCK_INLINE.load(AOrd::SeqCst), 0, "the submit waited for the device (may_block {may_block})");
        assert_eq!(block_seen(), vec![(1, true, 1, 512)], "only the write was queued");
        assert_eq!(__io_ring_parked_for_tests(slot_of(id)), 1);
        assert_eq!(KICKS.load(AOrd::SeqCst), 1, "the worker was not woken (may_block {may_block})");
        assert!(io_ring_worker_pass() >= 1);
        // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
        let mut got = unsafe { drain(phys) };
        got.sort();
        assert_eq!(got, vec![(1, 512, CQE_F_QUEUED), (2, 512, 0)]);
        assert_eq!(BLOCK_INLINE.load(AOrd::SeqCst), 1, "the worker did not run the read");
        assert!(io_ring_destroy(id));
    }
}

/// A ring that cannot park another entry does not refuse the block entry, nor
/// run it in the submit: it waits in its place for one of the ring's own
/// requests to end, and the worker does not wait for the device on its account.
#[test]
fn block_entry_past_the_parked_slots_waits_for_worker() {
    // The last entry needs room in both queues after the parked set is full.
    host_needs!(azos_limits::IORING_ASYNC && PARKED_SLOTS < RING_SQ_SIZE.min(RING_CQ_SIZE), "CONFIG_IORING_ASYNC=y+CONFIG_IORING_MAX_PARKED=8");
    let (_g, id, phys) = block_ring();
    let mut batch = Vec::new();
    for i in 0..=PARKED_SLOTS as u64 {
        batch.push(blk(OP_BLOCK_WRITE, 0, 512, i as u16, 0, i));
    }
    // SAFETY: `phys` is this test's live ring page, no other user (see `push_all_unsettled`).
    assert_eq!(unsafe { push_all_unsettled(id, phys, &batch) }, 0);
    assert_eq!(BLOCK_INLINE.load(AOrd::SeqCst), 0, "the submit waited for the device");
    assert_eq!(__io_ring_parked_for_tests(slot_of(id)), PARKED_SLOTS as u32);
    assert_eq!(block_reqs().len(), PARKED_SLOTS);
    io_ring_worker_pass();
    assert_eq!(BLOCK_INLINE.load(AOrd::SeqCst), 0, "the worker waited for the device");
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    let mut got: Vec<u64> = unsafe { drain(phys) }.iter().map(|c| c.0).collect();
    got.sort();
    assert_eq!(got, (0..=PARKED_SLOTS as u64).collect::<Vec<_>>());
    assert_eq!(__io_ring_parked_for_tests(slot_of(id)), 0);
    assert!(io_ring_destroy(id));
}

/// Timers that never end keep every parked slot but a block entry's own: its writes go through that one, one by one.
#[test]
fn timers_leave_a_block_slot() {
    host_needs!(azos_limits::IORING_ASYNC && PARKED_SLOTS + 2 <= RING_SQ_SIZE.min(RING_CQ_SIZE), "CONFIG_IORING_ASYNC=y+CONFIG_IORING_MAX_PARKED=8");
    let (_g, id, phys) = block_ring();
    let mut batch: Vec<_> = (0..RING_MAX_PARKED).map(|_| tagged(sqe(OP_TIMER, 10, 0, 0, 0, 0), 90)).collect();
    batch.extend(writes(&[1, 2]));
    // SAFETY: `phys` is this test's live ring page, no other user (see `push_all_unsettled`, `drain`).
    unsafe {
        assert_eq!(push_all_unsettled(id, phys, &batch), 0);
        assert_eq!(queued_sectors(), vec![1]);
        io_ring_worker_pass();
        assert_eq!(drain(phys), vec![(1, 512, CQE_F_QUEUED), (2, 512, CQE_F_QUEUED)]);
    }
    assert_eq!(BLOCK_INLINE.load(AOrd::SeqCst), 0, "the worker waited for the device");
    assert_eq!(__io_ring_parked_for_tests(slot_of(id)), RING_MAX_PARKED as u32);
    assert!(io_ring_destroy(id));
}

/// A LINKed block write is a barrier: the entry behind it does not run
/// until the request is over, and a failed request cancels it.
#[test]
fn a_linked_block_write_is_a_barrier_and_its_failure_cancels_the_next_entry() {
    host_needs!(azos_limits::IORING_ASYNC, "CONFIG_IORING_ASYNC=y");
    let (_g, id, phys) = block_ring();
    // SAFETY: `phys` is this test's live ring page, no other user (see `push_all`).
    let n = unsafe {
        push_all_unsettled(id, phys, &[blk(OP_BLOCK_WRITE, 0, 512, 0, SQE_F_LINK, 1), ent(OP_NOP, 0, 0, 2)])
    };
    assert_eq!(n, 0, "the entry behind the barrier ran");
    io_ring_worker_pass();
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    assert_eq!(unsafe { drain(phys) }, vec![(1, 512, CQE_F_QUEUED)]);
    assert_eq!(io_ring_submit(id), 1);
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    assert_eq!(unsafe { drain(phys) }, vec![(2, 0, 0)]);
    // A failed one cancels what it guarded.
    BLOCK_FAILS.store(true, AOrd::SeqCst);
    // SAFETY: `phys` is this test's live ring page, no other user (see `push_all`).
    let n = unsafe {
        push_all_unsettled(id, phys, &[blk(OP_BLOCK_WRITE, 0, 512, 0, SQE_F_LINK, 3), ent(OP_NOP, 0, 0, 4)])
    };
    assert_eq!(n, 0);
    io_ring_worker_pass();
    let eio = azos_abi::error::Status::Io.to_syscall_ret() as i32;
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    assert_eq!(unsafe { drain(phys) }, vec![(3, eio, 0)]);
    assert_eq!(io_ring_submit(id), 1);
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    assert_eq!(unsafe { drain(phys) }, vec![(4, IO_ERR_CANCELED, CQE_F_REFUSED)]);
    assert!(io_ring_destroy(id));
}

/// The device holds a request: the worker posts nothing and takes nothing
/// from the ring; the owner's next submit reaps what is over.
#[test]
fn a_block_entry_stays_parked_while_its_request_is_in_the_device() {
    host_needs!(azos_limits::IORING_ASYNC, "CONFIG_IORING_ASYNC=y");
    let (_g, id, phys) = block_ring();
    BLOCK_HOLD.store(true, AOrd::SeqCst);
    // SAFETY: `phys` is this test's live ring page, no other user (see `push_all_unsettled`).
    assert_eq!(unsafe { push_all_unsettled(id, phys, &[blk(OP_BLOCK_WRITE, 0, 512, 0, 0, 1)]) }, 0);
    io_ring_worker_pass();
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    assert!(unsafe { drain(phys) }.is_empty());
    assert_eq!(io_ring_submit(id), 0);
    assert_eq!(__io_ring_parked_for_tests(slot_of(id)), 1);
    // Over, with nobody to post it: the owner's own pass reaps it.
    BLOCK_HOLD.store(false, AOrd::SeqCst);
    BLOCK_REQS.lock().unwrap_or_else(|e| e.into_inner())[0].state = OK;
    assert_eq!(io_ring_submit(id), 1);
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    assert_eq!(unsafe { drain(phys) }, vec![(1, 512, CQE_F_QUEUED)]);
    assert!(io_ring_destroy(id));
}

/// A request is collected once: when the completion cannot be written
/// (a hostile `cq_head` makes the CQ read full) the entry stays parked and
/// its request is not polled; with room it completes.
///
/// **Canary.** Poll before the room check in `reap_parked`: the request
/// disappears and the entry never completes.
#[test]
fn a_full_cq_does_not_consume_the_request_it_cannot_post() {
    host_needs!(azos_limits::IORING_ASYNC, "CONFIG_IORING_ASYNC=y");
    let (_g, id, phys) = block_ring();
    let ring = azos_mm::addr::phys_to_virt(phys) as *mut IoRing;
    // SAFETY: `phys` is this test's live ring page, no other user (see `push_all_unsettled`).
    assert_eq!(unsafe { push_all_unsettled(id, phys, &[blk(OP_BLOCK_WRITE, 0, 512, 0, 0, 1)]) }, 0);
    BLOCK_REQS.lock().unwrap_or_else(|e| e.into_inner())[0].state = OK;
    // SAFETY: `ring` is this test's live ring page; this is an atomic access.
    unsafe { (*ring).cq_head.store(5, Ordering::Release) };
    io_ring_worker_pass();
    assert_eq!(block_reqs().len(), 1, "the request was collected with no room to post it");
    assert_eq!(__io_ring_parked_for_tests(slot_of(id)), 1);
    // SAFETY: `ring` is this test's live ring page; this is an atomic access.
    unsafe { (*ring).cq_head.store(0, Ordering::Release) };
    io_ring_worker_pass();
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    assert_eq!(unsafe { drain(phys) }, vec![(1, 512, CQE_F_QUEUED)]);
    assert!(io_ring_destroy(id));
}

/// A ring destroyed with a request in flight orphans it: the request layer
/// keeps its slot until somebody collects it, so the worker is told and
/// collects it. Every way a ring dies: destroy, the owner's exit, the
/// owner's exit with a pass in flight (at the release).
///
/// **Canary.** Skip `orphan_blocks` in `destroy_locked`: no orphan, and the
/// request layer's slot is held for good.
#[test]
fn a_ring_that_dies_with_a_request_in_flight_hands_it_to_the_worker() {
    host_needs!(azos_limits::IORING_ASYNC, "CONFIG_IORING_ASYNC=y");
    let (_g, id, phys) = block_ring();
    // SAFETY: `phys` is this test's live ring page, no other user (see `push_all_unsettled`).
    let q = |id: u32, phys: usize| unsafe { push_all_unsettled(id, phys, &[blk(OP_BLOCK_WRITE, 0, 512, 0, 0, 1)]) };
    // Destroyed.
    assert_eq!(q(id, phys), 0);
    let kicks = KICKS.load(AOrd::SeqCst);
    assert!(io_ring_destroy(id));
    assert_eq!(block_orphans(), vec![1]);
    assert_eq!(KICKS.load(AOrd::SeqCst), kicks + 1, "the worker was not told");
    assert_eq!(io_ring_worker_pass(), 0, "a vacated ring was posted");
    assert!(block_reqs().is_empty(), "the worker did not drain the orphan");
    // The owner exits.
    let (id, phys) = io_ring_create(OWNER as usize).unwrap();
    assert_eq!(q(id, phys), 0);
    io_ring_release_all(OWNER);
    assert_eq!(block_orphans(), vec![1, 2]);
    io_ring_worker_pass();
    assert!(block_reqs().is_empty());
    // The owner exits while a pass holds the ring: orphaned at the release.
    let (id, phys) = io_ring_create(OWNER as usize).unwrap();
    assert_eq!(q(id, phys), 0);
    let claim = claim_ring(id).expect("claim");
    io_ring_release_all(OWNER);
    assert_eq!(block_orphans(), vec![1, 2], "orphaned under a live pass");
    claim.release(None, false);
    assert_eq!(block_orphans(), vec![1, 2, 3]);
    io_ring_worker_pass();
    assert!(block_reqs().is_empty());
}

/// The seccomp and pledge questions of a block entry are asked once for a
/// queued one, and the entry is refused before the layer is reached.
#[test]
fn a_block_entry_the_profile_denies_never_reaches_the_layer() {
    let (_g, id, phys) = block_ring();
    IFACE_DENIES.store(azos_devif::key::BLOCK as u32, AOrd::SeqCst);
    // SAFETY: `phys` is this test's live ring page, no other user (see `push_all_unsettled`).
    assert_eq!(unsafe { push_all_unsettled(id, phys, &[blk(OP_BLOCK_WRITE, 0, 512, 0, 0, 1)]) }, 1);
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    assert_eq!(unsafe { drain(phys) }, vec![(1, IO_ERR_SECCOMP, CQE_F_REFUSED)]);
    assert!(block_seen().is_empty() && block_reqs().is_empty());
    assert!(io_ring_destroy(id));
}

// ── OP_CALL ────────────────────────────────────────────────────────────

/// Put `words` in the message window at `offset` of `phys`'s data buffer.
unsafe fn put_window(phys: usize, offset: usize, words: &[u64]) {
    let ring = phys as *mut IoRing;
    for (i, w) in words.iter().enumerate() {
        (&mut (*ring).data_buf)[offset + i * 8..offset + i * 8 + 8].copy_from_slice(&w.to_ne_bytes());
    }
}

/// The window at `offset`, as words.
unsafe fn window(phys: usize, offset: usize) -> [u64; CALL_WORDS] {
    let ring = phys as *const IoRing;
    let mut out = [0u64; CALL_WORDS];
    for (i, o) in out.iter_mut().enumerate() {
        let b = &(&(*ring).data_buf)[offset + i * 8..offset + i * 8 + 8];
        *o = u64::from_ne_bytes(b.try_into().unwrap());
    }
    out
}

/// **An `OP_CALL` hands the endpoint the request words of its window, once,
/// and writes the reply back over the whole window**: status in the
/// completion, the value after it, zeros past it (the stale request words
/// do not survive as reply words).
///
/// **Canary.** Write back only `n` reply words: word 3 still reads the
/// request's 0x33.
#[test]
fn a_call_entry_passes_its_window_and_answers_over_it() {
    let _g = setup();
    io_ring_register_ops(&TEST_OPS);
    let (id, phys) = io_ring_create(OWNER as usize).unwrap();
    unsafe { put_window(phys, 64, &[0xAB00_0001, 41, 0x22, 0x33]) };
    let c = unsafe { submit_one_cqe(id, phys, sqe(OP_CALL, 9, 64, 2, 0, 0)) };
    assert_eq!(done(c), (7, 0));
    assert_eq!(calls_seen(), vec![(OWNER, 9, vec![0xAB00_0001, 41])], "only `param2` words are the request");
    assert_eq!(unsafe { window(phys, 64) }, [7, 42, 0, 0, 0, 0, 0, 0]);
}

/// **A window the buffer cannot hold, a misaligned one, and a word count
/// of 0 or past the message's are refused before the endpoint is asked.**
///
/// **Canary.** Drop the `offset % 8` test: the misaligned window reaches
/// the endpoint.
#[test]
fn a_call_entry_with_a_bad_window_is_refused_unasked() {
    let _g = setup();
    io_ring_register_ops(&TEST_OPS);
    let (id, phys) = io_ring_create(OWNER as usize).unwrap();
    let last = (RING_DATA_BUF_SIZE - CALL_WINDOW) as u32;
    for (off, n) in [(last + 8, 1), (4, 1), (0, 0), (0, CALL_WORDS as u32 + 1), (u32::MAX - 7, 1)] {
        let c = unsafe { submit_one_cqe(id, phys, sqe(OP_CALL, 9, off, n, 0, 0)) };
        assert_eq!(done(c), (IO_ERR_INVALID_PARAM, CQE_F_REFUSED), "offset {off} words {n}");
    }
    assert!(calls_seen().is_empty());
    let c = unsafe { submit_one_cqe(id, phys, sqe(OP_CALL, 9, last, CALL_WORDS as u32, 0, 0)) };
    assert_eq!(done(c), (7, 0), "the last window of the buffer is a window");
}

/// Queue `n` `OP_CALL` entries (each its own window, one request word), the
/// first `linked` of them chained by `SQE_F_LINK` to the next, each tagged
/// with its index in `user_data`.
unsafe fn queue_calls_at(phys: usize, n: usize, linked: bool) {
    for k in 0..n {
        put_window(phys, k * CALL_WINDOW, &[0xAB00_0000 + k as u64]);
        let mut e = sqe(OP_CALL, 9, (k * CALL_WINDOW) as u32, 1, 0, 0);
        e.user_data = k as u64;
        if linked {
            e.flags |= SQE_F_LINK;
        }
        queue(phys, e);
    }
}

/// The pass's completions, oldest first, as `(user_data, result, flags)`.
unsafe fn completions(phys: usize, from: u32) -> Vec<(u64, i32, u32)> {
    let ring = phys as *const IoRing;
    let tail = (*ring).cq_tail.load(Ordering::Acquire);
    (from..tail).map(|i| {
        let c = (*ring).cq_entries[(i as usize) % RING_CQ_SIZE];
        (c.user_data, c.result, c.flags)
    }).collect()
}

/// **The header deadline reaches every `OP_CALL` entry of the pass, once
/// read, and a refusal the endpoint makes with a receipt (here the test
/// endpoint stands in for one that finds the deadline spent; the kernel's
/// own refuses nothing for it) lands in the entry's window**: 8 entries under one deadline, the test clock
/// lets 5 start in time, so 3 complete `Deadline` with `CQE_F_REFUSED`, the
/// receipt, kind 0 and the deadline in their windows (the replies of the
/// other 5 are in theirs). Each entry is one compare of the pass's word; the
/// kernel keeps no batch state, so how many fit is the client's to read off
/// the completions ("k of N"). A pass with no deadline word asks none.
///
/// **Canary** `ring-deadline-canary`: the pass reads no deadline (it is 0 for
/// every entry), so none is refused and the count of refusals reads 0.
#[test]
fn a_header_deadline_refuses_the_entries_that_find_it_expired_with_a_receipt() {
    let _g = setup();
    io_ring_register_ops(&TEST_OPS);
    let (id, phys) = io_ring_create(OWNER as usize).unwrap();
    let ring = phys as *mut IoRing;
    const D: u64 = 5_000_000;
    CLOCK_LIMIT.store(5, AOrd::SeqCst);
    unsafe {
        (*ring).deadline.store(D, Ordering::Release);
        queue_calls_at(phys, 8, false);
    }
    assert_eq!(io_ring_submit(id), 8);
    let c = unsafe { completions(phys, 0) };
    assert_eq!(c.len(), 8);
    for (k, (ud, res, fl)) in c.iter().enumerate() {
        assert_eq!(*ud, k as u64);
        if k < 5 {
            assert_eq!((*res, *fl), (7, 0), "entry {k} started in time");
        } else {
            assert_eq!((*res, *fl), (-216, CQE_F_REFUSED), "entry {k} found the deadline expired");
            assert_eq!(unsafe { window(phys, k * CALL_WINDOW) }[..4], [RECEIPT, 0, D, 0], "the receipt in the window of entry {k}");
        }
    }
    assert_eq!(DEADLINES_SEEN.lock().unwrap().len(), 8, "every entry was handed the pass's deadline");
    assert!(DEADLINES_SEEN.lock().unwrap().iter().all(|d| *d == D));
    // The reply of an entry that ran replaced its whole window.
    assert_eq!(unsafe { window(phys, 0) }[..2], [7, 0]);
}

/// **`SQE_F_LINK` stops the chain at the first refusal**: the entries after
/// it complete `Canceled` and never reach the endpoint, so a linked batch
/// is "all or nothing, in order" while an unlinked one is "as many as fit".
///
/// **Canary** `ring-deadline-canary`: no entry is refused, so the chain runs
/// to its end and the cancelled entries read as served.
#[test]
fn a_linked_batch_stops_at_the_first_entry_that_finds_the_deadline_expired() {
    let _g = setup();
    io_ring_register_ops(&TEST_OPS);
    let (id, phys) = io_ring_create(OWNER as usize).unwrap();
    let ring = phys as *mut IoRing;
    CLOCK_LIMIT.store(2, AOrd::SeqCst);
    unsafe {
        (*ring).deadline.store(7_000_000, Ordering::Release);
        queue_calls_at(phys, 5, true);
    }
    assert_eq!(io_ring_submit(id), 5);
    let c = unsafe { completions(phys, 0) };
    assert_eq!(c.iter().map(|x| x.1).collect::<Vec<_>>(), vec![7, 7, -216, IO_ERR_CANCELED, IO_ERR_CANCELED]);
    assert_eq!(c[2].2, CQE_F_REFUSED);
    assert_eq!(CALLS.load(AOrd::SeqCst), 2, "the refused and the cancelled entries never reached the endpoint");
}

/// **A pass with no deadline word asks nothing, and a refusal without a
/// receipt leaves the window as ring 3 wrote it**: the endpoint is handed 0,
/// every entry runs, and a stale handle still leaves its window alone.
#[test]
fn no_header_deadline_means_none_and_a_refusal_with_no_receipt_leaves_the_window() {
    let _g = setup();
    io_ring_register_ops(&TEST_OPS);
    let (id, phys) = io_ring_create(OWNER as usize).unwrap();
    unsafe { queue_calls_at(phys, 3, false) };
    assert_eq!(io_ring_submit(id), 3);
    assert!(DEADLINES_SEEN.lock().unwrap().iter().all(|d| *d == 0), "nothing was held to a deadline");
    let c = unsafe { completions(phys, 0) };
    assert!(c.iter().all(|x| (x.1, x.2) == (7, 0)));
    unsafe { put_window(phys, 0, &[7, 8]) };
    let c = unsafe { submit_one_cqe(id, phys, sqe(OP_CALL, BAD_CAP, 0, 2, 0, 0)) };
    assert_eq!(done(c), (E_STALE, CQE_F_REFUSED));
    assert_eq!(unsafe { window(phys, 0) }[..2], [7, 8], "no receipt: the window is untouched");
}

/// **A refused call leaves its window as ring 3 wrote it, and the profile
/// is asked for `SYS_IPC_CALL` before anything else**: a profile without
/// the call refuses the entry with the endpoint never asked.
///
/// **Canary.** Gate `OP_CALL` on another syscall in `opcode_gate`: the
/// denied profile lets the entry reach the endpoint.
#[test]
fn a_refused_call_writes_nothing_and_the_call_is_asked_of_the_profile() {
    let _g = setup();
    io_ring_register_ops(&TEST_OPS);
    let (id, phys) = io_ring_create(OWNER as usize).unwrap();
    unsafe { put_window(phys, 0, &[7, 8]) };
    let c = unsafe { submit_one_cqe(id, phys, sqe(OP_CALL, BAD_CAP, 0, 2, 0, 0)) };
    assert_eq!(done(c), (E_STALE, CQE_F_REFUSED));
    assert_eq!(unsafe { window(phys, 0) }[..2], [7, 8]);

    SECCOMP_DENIES.store(azos_abi::syscall_nr::SYS_IPC_CALL, AOrd::SeqCst);
    let c = unsafe { submit_one_cqe(id, phys, sqe(OP_CALL, 9, 0, 2, 0, 0)) };
    SECCOMP_DENIES.store(0, AOrd::SeqCst);
    assert_eq!(done(c), (IO_ERR_SECCOMP, CQE_F_REFUSED));
    assert!(calls_seen().is_empty());
}
