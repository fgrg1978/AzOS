// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;
use crate::lend::fake;

const FILE: u32 = 0x11;
/// The task that runs the worker's passes.
const WK: u32 = 77;

fn ring_of(owner: u32) -> (u32, usize) {
    azos_sched::shim_set_current(owner, 0);
    io_ring_create(owner as usize).unwrap()
}

fn worker_pass() -> u32 {
    azos_sched::shim_set_current(WK, 0);
    io_ring_worker_pass()
}

/// One file write a real-time submitter leaves to the worker.
fn hand_off((id, phys): (u32, usize), len: u32) {
    // SAFETY: `phys` is this test's live ring page; every access is by the test thread, between passes.
    unsafe { queue(phys, sqe(OP_FILE_WRITE, FILE, 0, len, 0, 0)) };
    assert_eq!(io_ring_submit(id), 0, "the entry is the worker's");
}

/// **The worker serves the most urgent owner's ring first**, whatever its slot; fair owners keep slot
/// order behind it.
///
/// **Canary** `ioring-sweep-by-index-canary`: the rings run by slot.
#[test]
fn urgent_ring_served_first() {
    let _g = setup();
    io_ring_register_ops(&TEST_OPS);
    fake::install();
    let (fair, rt, dl) = (ring_of(OWNER), ring_of(OTHER), ring_of(3));
    fake::set_slot_urge(OTHER as usize, 6);
    fake::set_slot_urge(3, 1);
    MAY_BLOCK.store(false, AOrd::SeqCst);
    for (ring, len) in [(fair, 8), (rt, 16), (dl, 24)] {
        hand_off(ring, len);
    }
    assert_eq!(worker_pass(), 3);
    let order: Vec<u32> = io_seen().iter().map(|e| e.0).collect();
    assert_eq!(order, vec![3, OTHER, OWNER]);
}

/// The urgency the worker held for the ring while each file entry ran.
static LENT: Mutex<Vec<Option<crate::lend::Urge>>> = Mutex::new(Vec::new());
fn hook_lent_file(_o: u32, _c: u64, _p: azos_abi::fs::Place, _w: bool, b: SharedWindow<'_>) -> OpResult {
    LENT.lock().unwrap_or_else(|e| e.into_inner()).push(fake::held_for_ring(WK, 0));
    Ok(b.len() as i32)
}

/// **From the hand-off to the end of its pass the worker holds the owner's urgency**, a lend of its
/// own per ring, and nothing after it. A fair owner lends nothing.
///
/// **Canary** `ioring-worker-unlent-canary`: no lend at the hand-off or in the pass.
#[test]
fn worker_lent_owner_urgency() {
    static OPS_LENT: IoRingOps = IoRingOps { file_io: hook_lent_file, ..TEST_OPS };
    let _g = setup();
    io_ring_register_ops(&OPS_LENT);
    LENT.lock().unwrap_or_else(|e| e.into_inner()).clear();
    fake::install();
    let ring = ring_of(OWNER);
    assert_eq!(ring.0, 0);
    assert_eq!(worker_pass(), 0, "the first pass tells who the worker is");
    MAY_BLOCK.store(false, AOrd::SeqCst);
    for (urge, want) in [(6, Some(6)), (crate::lend::NONE, None)] {
        fake::set_slot_urge(OWNER as usize, urge);
        azos_sched::shim_set_current(OWNER, 0);
        hand_off(ring, 8);
        assert_eq!(fake::held_for_ring(WK, 0), want, "from the hand-off on");
        assert_eq!(worker_pass(), 1);
        assert_eq!(LENT.lock().unwrap().pop(), Some(want), "while the entry ran");
        assert_eq!(fake::live(), 0, "a lend outlived the pass");
    }
}

/// The end of a child lends the worker the urgency of the owner that waits for it, until its completion is posted.
#[test]
fn child_end_lends_owner_urgency() {
    let _g = setup();
    io_ring_register_ops(&TEST_OPS);
    fake::install();
    let (id, phys) = ring_of(OWNER);
    assert_eq!(worker_pass(), 0, "the first pass tells who the worker is");
    fake::set_slot_urge(OWNER as usize, 6);
    azos_sched::shim_set_current(OWNER, 0);
    // SAFETY: `phys` is this test's live ring page, used by this thread between passes.
    unsafe { queue(phys, sqe(OP_DOMAIN_WAIT, 1, 0, 0, 0, 0)) };
    assert_eq!((io_ring_submit(id), fake::live()), (0, 0), "an armed wait lends nothing");
    CHILD_NOTES.lock().unwrap().push((1, 0));
    io_ring_child_ended(OWNER);
    assert_eq!(fake::held_for_ring(WK, id as usize), Some(6));
    assert_eq!(worker_pass(), 1);
    assert_eq!(fake::live(), 0, "a lend outlived the completion");
}

/// **A block entry is started within its pass's deadline or not at all.** The layer is told the
/// deadline; one already passed refuses the entry before the layer sees it.
///
/// **Canary.** Pass 0 for the deadline in `dispatch_block`: the layer hears of none.
#[test]
fn block_entry_carries_deadline() {
    host_needs!(azos_limits::IPC_DEADLINE_CHAIN && azos_limits::IORING_ASYNC, "CONFIG_IPC_DEADLINE_CHAIN=y+CONFIG_IORING_ASYNC=y");
    let (_g, id, phys) = setup_unpriv();
    let ring = phys as *mut IoRing;
    grant_dev(OWNER, azos_devif::key::BLOCK, 1, CapPerms::RW);
    BLOCK_DUE.lock().unwrap_or_else(|e| e.into_inner()).clear();
    NOW_NS.store(100, AOrd::SeqCst);
    // SAFETY: `phys` and `ring` are this test's live ring page; every access is by the test thread,
    // between passes.
    unsafe {
        for deadline in [0, 500] {
            (*ring).deadline.store(deadline, Ordering::Release);
            queue(phys, sqe(OP_BLOCK_READ, 1, 0, 512, 0, 0));
            assert_eq!(io_ring_submit(id), 0, "queued");
        }
        assert_eq!(*BLOCK_DUE.lock().unwrap(), vec![0, 500]);
        NOW_NS.store(500, AOrd::SeqCst);
        queue(phys, sqe(OP_BLOCK_READ, 1, 0, 512, 0, 0));
        assert_eq!(io_ring_submit(id), 1);
        assert_eq!(done((*ring).cq_entries[0]), (IO_ERR_DEADLINE, CQE_F_REFUSED));
        assert_eq!(BLOCK_DUE.lock().unwrap().len(), 2, "a late entry reached the block layer");
    }
}

/// The ring page whose next send publishes one more entry, as an owner on another hart would.
static LATE: AtomicUsize = AtomicUsize::new(0);
fn hook_send_publishes(_o: u32, _c: u64, d: SharedWindow<'_>, _label: &dyn Fn() -> u32) -> OpResult {
    let phys = LATE.swap(0, AOrd::SeqCst);
    if phys != 0 {
        // SAFETY: the pass that calls this hook only reads the tail and the entries before it.
        unsafe { queue(phys, tagged(sqe(OP_NOP, 0, 0, 0, 0, 0), 0x3)) };
    }
    Ok(d.len() as i32)
}

/// **A retired poller leaves a ring that works by submit and no entry behind**: what was published
/// before the owner could read the flag, and what was published during the last pass, both ran.
///
/// **Canaries.** Return right after the first pass: entry 3 never completes. Leave `SQ_F_NEED_WAKEUP`
/// clear: the flags row.
#[test]
fn retired_poller_leaves_nothing() {
    host_needs!(azos_limits::IORING_SQPOLL, "CONFIG_IORING_SQPOLL=y");
    static OPS_LATE: IoRingOps = IoRingOps { net_send: hook_send_publishes, ..TEST_OPS };
    let (_g, id, phys, r) = setup_sqpoll();
    io_ring_register_ops(&OPS_LATE);
    assert!(io_ring_permit_sqpoll(OWNER, 20));
    let ring = phys as *mut IoRing;
    // SAFETY: `phys` and `ring` are this test's live ring page; every access is by the test thread.
    unsafe {
        queue(phys, tagged(sqe(OP_SQPOLL_START, 0, 0, 0, 0, 0), 0x1));
        assert_eq!(io_ring_submit_ref(OWNER, r), Ok(1));
        queue(phys, tagged(sqe(OP_NET_SEND, 0x11, 0, 4, 0, 0), 0x2));
        LATE.store(phys, AOrd::SeqCst);

        let claim = claim_ring(id).expect("claim");
        assert!(!io_ring_sqpoll_retire(r), "retired under another pass");
        claim.release(None, false);
        assert!(io_ring_sqpoll_retire(r));

        let tags: Vec<u64> = (0..(*ring).cq_tail.load(Ordering::Acquire)).map(|i| (*ring).cq_entries[i as usize].user_data).collect();
        assert_eq!(tags, vec![0x1, 0x2, 0x3]);
        assert_eq!(sq_flags(phys), SQ_F_NEED_WAKEUP, "ring 3 must enter from now on");
        assert_eq!(__io_ring_poller_for_tests(id), (0, 0));
        assert_eq!(io_ring_sqpoll_pass(r), SqpollPass::Busy, "the poller still has a ring");
        queue(phys, sqe(OP_NOP, 0, 0, 0, 0, 0));
        assert_eq!(io_ring_submit_ref(OWNER, r), Ok(1), "a submit runs its own entries again");
    }
    assert!(io_ring_sqpoll_retire(0xFFFF_FF00), "a ring that is gone has no poller");
}
