// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A ring its owner restricted: what no pass runs any more, whoever runs it.

use super::*;

const NO: (i32, u32) = (IO_ERR_RESTRICTED, CQE_F_REFUSED);
/// What the test socket answers a send of four bytes.
const SENT: (i32, u32) = (4, CQE_F_QUEUED);
const INVALID: (i32, u32) = (IO_ERR_INVALID_PARAM, CQE_F_REFUSED);

const fn bits(ops: &[u16]) -> u64 {
    let (mut m, mut i) = (0, 0);
    while i < ops.len() {
        m |= 1 << ops[i];
        i += 1;
    }
    m
}

fn slot(op: u16, index: u32) -> SqEntry {
    SqEntry { flags: SQE_F_SLOT, ..sqe(op, index, 0, 4, 0, 0) }
}

fn restrict(id: u32, allowed: u64, list: Option<&[u64]>) -> Result<(), IoRingCapError> {
    io_ring_restrict_ref(OWNER, io_ring_ref(id).expect("live"), allowed, list)
}

fn sent() -> Vec<u64> {
    NET_SEEN.lock().unwrap().iter().map(|s| s.1).collect()
}

/// An opcode the ring gave up completes refused and recorded, with no question asked and nothing run, and cancels what
/// is linked behind it. One it kept runs.
#[test]
fn masked_opcode_is_refused_unasked() {
    let (_g, id, phys) = setup_unpriv();
    let ring = phys as *mut IoRing;
    restrict(id, bits(&[OP_NOP, OP_NET_RECV]), None).unwrap();
    // SAFETY: `phys` is this test's live ring page, used by this thread between passes.
    unsafe {
        assert_eq!(done(submit_one_cqe(id, phys, sqe(OP_NET_SEND, 0x11, 0, 4, 0, 0))), NO);
        assert!(asked().is_empty(), "a masked opcode asked {:?}", asked());
        assert!(sent().is_empty(), "a masked send reached the socket");
        assert_eq!(denials(), [(OWNER, ty::IORING)]);
        assert_eq!(done(submit_one_cqe(id, phys, sqe(OP_NET_RECV, 0x11, 0, 4, 0, 0))), (4, 0));
        assert_eq!(done(submit_one_cqe(id, phys, sqe(OP_CANCEL, 1, 0, 0, 0, 0))), NO, "the ring's own opcodes too");

        let first = (*ring).cq_tail.load(Ordering::Acquire) as usize;
        queue(phys, SqEntry { flags: SQE_F_LINK, ..sqe(OP_NET_SEND, 0x11, 0, 4, 0, 0) });
        queue(phys, sqe(OP_NOP, 0, 0, 0, 0, 0));
        assert_eq!(io_ring_submit(id), 2);
        assert_eq!(done((*ring).cq_entries[first]), NO);
        assert_eq!(done((*ring).cq_entries[first + 1]), (IO_ERR_CANCELED, CQE_F_REFUSED));
    }
}

/// An opcode past the mask's 64 bits is none of its bits: refused by a mask, unknown to a ring with none.
#[test]
fn mask_bits_have_no_alias() {
    let (_g, id, phys) = setup_unpriv();
    // SAFETY: as above.
    let run = |op| unsafe { done(submit_one_cqe(id, phys, sqe(op, 0x11, 0, 4, 0, 0))) };
    let wide = [64 + OP_NET_SEND, 0x100 + OP_NET_SEND];
    restrict(id, u64::MAX, None).unwrap();
    for op in [40, wide[0], wide[1]] {
        assert_eq!(run(op), (IO_ERR_INVALID_OP, CQE_F_REFUSED), "opcode {op}");
    }
    restrict(id, bits(&[OP_NET_SEND, 40]), None).unwrap();
    assert_eq!(wide.map(run), [NO; 2]);
    assert_eq!(run(40), (IO_ERR_INVALID_OP, CQE_F_REFUSED), "a bit makes no opcode");
    assert!(sent().is_empty());
    assert_eq!(run(OP_NET_SEND), SENT);
}

/// A second mask takes away and gives nothing back.
#[test]
fn restriction_never_widens() {
    let (_g, id, phys) = setup_unpriv();
    // SAFETY: as above.
    let run = |op| unsafe { done(submit_one_cqe(id, phys, sqe(op, 0x11, 0, 4, 0, 0))) };
    restrict(id, bits(&[OP_NET_SEND, OP_NET_RECV]), None).unwrap();
    restrict(id, u64::MAX, None).unwrap();
    assert_eq!(run(OP_NOP), NO);
    assert_eq!((run(OP_NET_SEND), run(OP_NET_RECV)), (SENT, (4, 0)));
    restrict(id, bits(&[OP_NET_RECV, OP_NOP]), None).unwrap();
    assert_eq!((run(OP_NET_SEND), run(OP_NOP)), (NO, NO));
    assert_eq!(run(OP_NET_RECV), (4, 0));
}

/// Another holder of the ring's capability restricts nothing, and a stale reference names no ring.
#[test]
fn only_the_owner_restricts() {
    let (_g, id, phys) = setup_unpriv();
    let r = io_ring_ref(id).unwrap();
    let _held: Cap<RingTarget> = mint(OTHER, r);
    assert_eq!(io_ring_restrict_ref(OTHER, r, 0, Some(&[])), Err(IoRingCapError::Cap(CapError::MissingPerms)));
    // SAFETY: as above.
    assert_eq!(unsafe { done(submit_one_cqe(id, phys, sqe(OP_NET_SEND, 0x11, 0, 4, 0, 0))) }, SENT);
    assert!(io_ring_destroy(id));
    assert_eq!(io_ring_restrict_ref(OWNER, r, 0, None), Err(IoRingCapError::Cap(CapError::Stale)));
}

/// The SQ poller's pass refuses what a submit refuses, a mask set after the poller started included.
#[test]
fn poller_holds_the_restriction() {
    let (_g, id, phys, r) = setup_sqpoll();
    let ring = phys as *mut IoRing;
    IO_RINGS.lock_irqsave()[id as usize].poller_tid = POLLER;
    // SAFETY: as above.
    unsafe {
        for (n, want) in [(1, SENT), (2, NO), (3, NO)] {
            match n {
                2 => restrict(id, bits(&[OP_NOP, OP_NET_SEND]), Some(&[0x11])).unwrap(),
                3 => restrict(id, bits(&[OP_NOP]), None).unwrap(),
                _ => {}
            }
            queue(phys, sqe(OP_NET_SEND, 0x22, 0, 4, 0, 0));
            assert!(matches!(io_ring_sqpoll_pass(r), SqpollPass::Done { ran: 1, .. }));
            assert_eq!(done((*ring).cq_entries[n - 1]), want, "pass {n}");
        }
    }
    assert_eq!(sent(), [0x22], "the poller ran an entry outside the restriction");
}

/// An entry handed to the worker before the ring was restricted meets the restriction when the worker runs it.
#[test]
fn worker_holds_the_restriction() {
    let (_g, id, phys) = setup_unpriv();
    let ring = phys as *mut IoRing;
    MAY_BLOCK.store(false, AOrd::SeqCst);
    // SAFETY: as above.
    unsafe {
        queue(phys, sqe(OP_FSYNC, 0x11, 0, 0, 0, 0));
        assert_eq!(io_ring_submit(id), 0, "a real-time submit leaves it to the worker");
        restrict(id, !bits(&[OP_FSYNC]), None).unwrap();
        io_ring_worker_pass();
        assert_eq!(done((*ring).cq_entries[0]), NO);
        assert!(io_seen().is_empty(), "the worker ran an opcode the ring gave up");

        let kicks = KICKS.load(AOrd::SeqCst);
        queue(phys, sqe(OP_FSYNC, 0x11, 0, 0, 0, 0));
        assert_eq!(io_ring_submit(id), 1, "a masked entry waits for no worker");
        assert_eq!(done((*ring).cq_entries[1]), NO);
        assert_eq!(KICKS.load(AOrd::SeqCst), kicks);
    }
}

/// `Busy`, and nothing changed, while a pass runs or an entry is parked: what was armed before keeps its handle.
#[test]
fn busy_ring_is_not_restricted() {
    let (_g, id, phys) = setup_unpriv();
    assert_eq!(id, 0);
    ACCEPT_WAITING.store(0, AOrd::SeqCst);
    OWNER_PASS_GAP.set(Some(|| assert_eq!(restrict(0, 0, Some(&[])), Err(IoRingCapError::Busy))));
    // SAFETY: as above.
    unsafe {
        queue_calls(phys, 1);
        assert_eq!(io_ring_submit(id), 1);
        assert_eq!(CALLS.load(AOrd::SeqCst), 1, "the pass that asked");
        queue(phys, tagged(sqe(OP_NET_ACCEPT, 0x22, 0, 0, 0, 0), 7));
        assert_eq!(io_ring_submit(id), 0);
        assert_eq!(restrict(id, 0, Some(&[])), Err(IoRingCapError::Busy));
        queue(phys, sqe(OP_CANCEL, 7, 0, 0, 0, 0));
        assert_eq!(io_ring_submit(id), 2);
        assert_eq!(restrict(id, 0, Some(&[])), Ok(()));
    }
}

/// No list while a buffer is registered: its index would go on reaching an object off the list. A mask is no list.
#[test]
fn registered_buffer_holds_off_list() {
    let (_g, id, phys) = setup_unpriv();
    // SAFETY: this thread is the ring's only user and no pass runs. The state is set by hand: the option may be off.
    let bufs = |r| unsafe { regbufs_of(id as usize).e[RING_MAX_REGBUFS - 1] = RegBuf { r, len: 64, ..RegBuf::FREE } };
    bufs(7);
    assert_eq!(restrict(id, bits(&[OP_NOP]), Some(&[0x11])), Err(IoRingCapError::Busy));
    // SAFETY: as above.
    let run = |e| unsafe { done(submit_one_cqe(id, phys, e)) };
    assert_eq!(run(sqe(OP_NET_SEND, 0x22, 0, 4, 0, 0)), SENT, "the refused call changed nothing");
    assert_eq!(restrict(id, !bits(&[OP_TIMER]), None), Ok(()));
    bufs(0);
    assert_eq!(restrict(id, u64::MAX, Some(&[0x11])), Ok(()));
    assert_eq!(run(sqe(OP_NET_SEND, 0x22, 0, 4, 0, 0)), NO);
}

/// With a list, an entry reaches the handles on it by index and no other capability by any name.
#[test]
fn listed_handles_go_by_index() {
    let (_g, id, phys) = setup_unpriv();
    // SAFETY: as above.
    let run = |e| unsafe { done(submit_one_cqe(id, phys, e)) };
    restrict(id, u64::MAX, Some(&[0x7_0000_0011, BAD_CAP as u64])).unwrap();
    assert_eq!(run(slot(OP_NET_SEND, 0)), SENT);
    assert_eq!(sent(), [0x7_0000_0011], "the whole word");
    assert_eq!(run(slot(OP_NET_SEND, 1)), (E_STALE, CQE_F_REFUSED), "a listed word is still resolved");
    for index in [2, RING_MAX_SLOTS as u32, u32::MAX] {
        assert_eq!(run(slot(OP_NET_SEND, index)), INVALID, "index {index}");
    }
    assert_eq!(run(SqEntry { param3: 1, ..slot(OP_NET_SEND, 0) }), INVALID, "the index is the whole field");
    assert_eq!(run(SqEntry { flags: SQE_F_SLOT, ..sqe(OP_NOP, 0, 0, 0, 0, 0) }), INVALID, "an opcode that names no capability");
    let before = denials().len();
    assert_eq!(run(SqEntry { param3: 7, ..sqe(OP_NET_SEND, 0x11, 0, 4, 0, 0) }), NO, "the listed word itself");
    assert_eq!(run(sqe(OP_NET_SEND, 0, 0, 4, 0, 0)), NO, "an index without its flag");
    assert_eq!(denials()[before..], [(OWNER, ty::IORING); 2]);
    assert_eq!(run(sqe(OP_NOP, 0, 0, 0, 0, 0)), (IO_OK, 0));
    assert_eq!(sent().len(), 1);

    assert_eq!(restrict(id, 0, Some(&[0x22])), Err(IoRingCapError::Restricted), "one list for life");
    assert_eq!(run(slot(OP_NET_SEND, 0)), SENT, "the refused call changed nothing");
}

/// The flag names nothing on a ring with no list.
#[test]
fn index_needs_a_list() {
    let (_g, id, phys) = setup_unpriv();
    // SAFETY: as above.
    let run = |e| unsafe { done(submit_one_cqe(id, phys, e)) };
    assert_eq!(run(slot(OP_NET_SEND, 0)), INVALID);
    assert_eq!(run(sqe(OP_NET_SEND, 0x11, 0, 4, 0, 0)), SENT);
    assert_eq!(sent(), [0x11]);
}

/// Every opcode that names a capability is held to the list, and no other one is.
#[test]
fn list_binds_every_named_capability() {
    let (_g, id, _phys) = setup_unpriv();
    restrict(id, u64::MAX, Some(&[])).unwrap();
    for op in 0..64u16 {
        let Some(gate) = opcode_gate(op) else { continue };
        let mut buf = [0u8; RING_DATA_BUF_SIZE];
        let step = dispatch_entry(
            &sqe(op, 0, 0, 0, 0, 0), over(&mut buf), &mut RegBufSet::EMPTY, &TEST_OPS, OWNER, true, true, false, true, 0,
            &Limits::of(id as usize),
        );
        let refused = matches!(step, Step::Done(Err(IO_ERR_RESTRICTED)));
        let names = !matches!(op, OP_TIMER | OP_SQPOLL_START | OP_BUF_UNREGISTER);
        assert_eq!(refused, names, "opcode {op} ({gate:?})");
    }
}

/// A block entry's index names a block endpoint, whose badge is the partition; a partition the owner holds off the
/// list is out of reach.
#[test]
fn listed_endpoint_names_its_partition() {
    let (_g, id, phys) = setup_unpriv();
    // SAFETY: as above.
    let run = |e| unsafe { done(submit_one_cqe(id, phys, e)) };
    let word = |key, badge, perms| {
        let cap = crate::endpoint::kernel_endpoint_cap(OWNER, perms, key, badge).expect("cap table full");
        (cap, cap_store::seal_handle(OWNER, cap.raw()))
    };
    let (listed, w) = word(azos_devif::key::BLOCK, 3, CapPerms::READ);
    let (_, other) = word(azos_devif::key::MOTOR, 3, CapPerms::RW);
    grant_dev(OWNER, azos_devif::key::BLOCK, 5, CapPerms::RW);
    restrict(id, u64::MAX, Some(&[w, other])).unwrap();
    let read = |index| SqEntry { flags: SQE_F_SLOT, ..sqe(OP_BLOCK_READ, index, 0, 512, 9, 0) };

    assert_eq!(run(read(0)), (512, 0));
    assert_eq!(block_seen(), [(3, false, 9, 512)]);
    let perm = (IO_ERR_PERM, CQE_F_REFUSED);
    assert_eq!(run(SqEntry { opcode: OP_BLOCK_WRITE, ..read(0) }), perm, "the listed handle only reads");
    assert_eq!(run(read(1)), perm, "another interface's endpoint");
    for badge in [3, 5] {
        assert_eq!(run(sqe(OP_BLOCK_READ, badge, 0, 512, 9, 0)), NO, "badge {badge}");
    }
    cap_store::with_table(OWNER, |t| t.delete(listed)).unwrap();
    grant_dev(OWNER, azos_devif::key::BLOCK, 3, CapPerms::READ);
    assert_eq!(run(read(0)), perm, "the listed handle is gone, whatever else names the partition");
    assert_eq!(block_seen().len(), 1);
}

/// A wait armed by index is on the listed handle, and ends when that is revoked.
#[test]
fn revoke_ends_listed_wait() {
    let (_g, id, phys) = setup_unpriv();
    let ring = phys as *mut IoRing;
    ACCEPT_WAITING.store(0, AOrd::SeqCst);
    restrict(id, u64::MAX, Some(&[0x55, 0x66])).unwrap();
    // SAFETY: as above.
    unsafe {
        queue(phys, SqEntry { param2: 0, ..slot(OP_NET_ACCEPT, 1) });
        assert_eq!(io_ring_submit(id), 0);
        SOCK_REVOKED.store(0x66, AOrd::SeqCst);
        assert_eq!(io_ring_submit(id), 1);
        assert_eq!(done((*ring).cq_entries[0]), (E_STALE, CQE_F_REFUSED));
    }
}

/// The next ring in the slot starts with no mask and no list.
#[test]
fn reused_ring_is_unrestricted() {
    let (_g, id, _) = setup_unpriv();
    restrict(id, bits(&[OP_NET_SEND]), Some(&[0x11])).unwrap();
    assert!(io_ring_destroy(id));
    let (next, phys) = io_ring_create(OWNER as usize).unwrap();
    assert_eq!(next, id);
    // SAFETY: as above.
    let run = |e| unsafe { done(submit_one_cqe(id, phys, e)) };
    assert_eq!(run(sqe(OP_NOP, 0, 0, 0, 0, 0)), (IO_OK, 0));
    assert_eq!(run(sqe(OP_NET_SEND, 0x22, 0, 4, 0, 0)), SENT);
    restrict(id, u64::MAX, Some(&[])).unwrap();
    assert_eq!(run(slot(OP_NET_SEND, 0)), INVALID, "the last ring's list");
}
