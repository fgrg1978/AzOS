// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::queued::{blk, block_ring, drain, push_all_unsettled, slot_of};
use super::*;

/// A block entry of partition badge 1 in registered buffer `slot`: `len` bytes at `off`, the 48-bit `sector` in `addr`
/// and `param3`.
fn fixed_blk(op: u16, slot: u16, off: u32, len: u32, sector: u64, ud: u64) -> SqEntry {
    SqEntry { flags: SQE_F_FIXED, reg: slot, addr: sector as u16, param3: (sector >> 16) as u32, ..blk(op, off, len, 0, 0, ud) }
}

/// Queue `e` on the ring and take every completion the submit wrote.
fn run(id: u32, phys: usize, e: SqEntry) -> Vec<(u64, i32, u32)> {
    run_all(id, phys, &[e])
}

/// [`run`] of several entries in one submit.
fn run_all(id: u32, phys: usize, es: &[SqEntry]) -> Vec<(u64, i32, u32)> {
    // SAFETY: `phys` is this test's live ring page, no other user (see `push_all_unsettled` and `drain`).
    unsafe {
        push_all_unsettled(id, phys, es);
        drain(phys)
    }
}

/// Register `len` bytes at `offset` of the arena in `slot`, with no worker pass, so a parked entry stays parked.
fn registered(id: u32, phys: usize, offset: u32, len: u32, slot: u16) {
    assert_eq!(run(id, phys, sqe(OP_BUF_REGISTER, 0x31, offset, len, 0, slot)), vec![(0, 0, 0)]);
}

/// Give `slot` back, as [`registered`] with no worker pass.
fn unregister(id: u32, phys: usize, slot: u16) {
    assert_eq!(run(id, phys, sqe(OP_BUF_UNREGISTER, 0, 0, 0, 0, slot)), vec![(0, 0, 0)]);
}

/// **A block read with `SQE_F_FIXED` lands in its registered buffer**, a run longer than the whole data buffer, at the
/// entry's offset and nowhere else; the sector the layer sees is the 48 bits of `addr` and `param3`.
///
/// **Canary.** Bound a block entry's window by the data buffer in `dispatch_block`: the run is refused `Invalid` and
/// never queued.
#[test]
fn a_fixed_block_read_lands_in_its_registered_buffer() {
    host_needs!(azos_limits::IORING_REGBUFS && azos_limits::IORING_ASYNC, "CONFIG_IORING_REGBUFS=y+CONFIG_IORING_ASYNC=y");
    let (_g, id, phys) = block_ring();
    registered(id, phys, 1024, 4096, 1);
    let ring = azos_mm::addr::phys_to_virt(phys) as *mut IoRing;
    // SAFETY: `ring` is this test's live ring page; no pass runs while the data buffer is accessed.
    unsafe { (&mut (*ring).data_buf).fill(0x11) };
    assert!(run(id, phys, fixed_blk(OP_BLOCK_READ, 1, 512, 3584, 0xBEEF_0007, 9)).is_empty(), "the submit completed it");
    assert_eq!(block_seen(), vec![(1, false, 0xBEEF_0007, 3584)]);
    let token = block_reqs()[0].token;
    io_ring_worker_pass();
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    assert_eq!(unsafe { drain(phys) }, vec![(9, 3584, 0)]);
    for i in 0..ARENA_LEN {
        let want = if (1536..5120).contains(&i) { pattern(token) } else { 0 };
        assert_eq!(arena_byte(i), want, "arena byte {i}");
    }
    // SAFETY: `ring` is this test's live ring page; no pass runs while the data buffer is accessed.
    assert!(unsafe { (&(*ring).data_buf).iter().all(|b| *b == 0x11) }, "a fixed read wrote the data buffer");
    assert!(io_ring_destroy(id));
}

/// **A parked fixed read lands only while its slot holds the pin it was queued with.** The slot given back and another
/// buffer registered in it before the device answers: the entry completes `Busy`, refused, nothing is written in
/// either buffer, and the request is left to the worker.
///
/// **Canaries.** Drop the pin compare of `pinned_window`: the bytes land in the second buffer. Drop the orphan call of
/// the reap: the request is never given up.
#[test]
fn a_parked_fixed_read_whose_slot_changed_writes_nothing() {
    host_needs!(azos_limits::IORING_REGBUFS && azos_limits::IORING_ASYNC, "CONFIG_IORING_REGBUFS=y+CONFIG_IORING_ASYNC=y");
    let (_g, id, phys) = block_ring();
    registered(id, phys, 0, 1024, 0);
    assert!(run(id, phys, fixed_blk(OP_BLOCK_READ, 0, 0, 1024, 5, 4)).is_empty());
    let token = block_reqs()[0].token;
    // One submit: a second one would find the slot empty, not changed.
    let swap = [sqe(OP_BUF_UNREGISTER, 0, 0, 0, 0, 0), sqe(OP_BUF_REGISTER, 0x31, 4096, 1024, 0, 0)];
    assert_eq!(run_all(id, phys, &swap), vec![(0, 0, 0); 2]);
    io_ring_worker_pass();
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    assert_eq!(unsafe { drain(phys) }, vec![(4, IO_ERR_BUF_GONE, CQE_F_REFUSED)]);
    assert!((0..ARENA_LEN).all(|i| arena_byte(i) == 0), "the read landed after its slot changed");
    assert_eq!(block_orphans(), vec![token]);
    assert_eq!(__io_ring_parked_for_tests(slot_of(id)), 0);
    assert!(io_ring_destroy(id));
}

/// **A fixed block write takes its bytes from the buffer when it is queued**, so the slot given back before the device
/// answers changes nothing: it completes `CQE_F_QUEUED` with its length.
///
/// **Canary.** Look the window of a write up again at the reap: it completes `Busy`.
#[test]
fn a_fixed_block_write_takes_its_bytes_at_the_submit() {
    host_needs!(azos_limits::IORING_REGBUFS && azos_limits::IORING_ASYNC, "CONFIG_IORING_REGBUFS=y+CONFIG_IORING_ASYNC=y");
    let (_g, id, phys) = block_ring();
    registered(id, phys, 0, 4096, 2);
    // SAFETY: inside the leaked arena; no pass runs.
    unsafe { core::ptr::write_bytes(arena() as *mut u8, 0x5A, 4096) };
    assert!(run(id, phys, fixed_blk(OP_BLOCK_WRITE, 2, 0, 4096, 1, 6)).is_empty());
    assert_eq!(block_reqs()[0].data, vec![0x5A; 4096], "the bytes are taken at the submit");
    unregister(id, phys, 2);
    io_ring_worker_pass();
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    assert_eq!(unsafe { drain(phys) }, vec![(6, 4096, CQE_F_QUEUED)]);
    assert!(pins().is_empty());
    assert!(io_ring_destroy(id));
}

/// **A fixed block entry is bounded by its buffer and by what the kernel may do with it**: an empty slot, a run past
/// the buffer and one of no whole sectors are refused `Invalid`; a read into a buffer a clone shares a frame of is
/// refused `Busy`, where a write from it is queued. None of the refused reaches the request layer.
///
/// **Canary.** Ask `buf_usable` of a block read as of a write (`sink` false): the shared read is queued.
#[test]
fn a_fixed_block_entry_is_bounded_by_its_buffer_and_its_use() {
    host_needs!(azos_limits::IORING_REGBUFS && azos_limits::IORING_ASYNC, "CONFIG_IORING_REGBUFS=y+CONFIG_IORING_ASYNC=y");
    let (_g, id, phys) = block_ring();
    registered(id, phys, 0, 1024, 0);
    let inval = IO_ERR_INVALID_PARAM;
    assert_eq!(run(id, phys, fixed_blk(OP_BLOCK_READ, 1, 0, 512, 0, 1)), vec![(1, inval, CQE_F_REFUSED)], "an empty slot");
    assert_eq!(run(id, phys, fixed_blk(OP_BLOCK_READ, 0, 512, 1024, 0, 2)), vec![(2, inval, CQE_F_REFUSED)], "past the buffer");
    assert_eq!(run(id, phys, fixed_blk(OP_BLOCK_WRITE, 0, 0, 100, 0, 3)), vec![(3, inval, CQE_F_REFUSED)], "no whole sector");
    BUF_SHARED.store(true, AOrd::SeqCst);
    assert_eq!(run(id, phys, fixed_blk(OP_BLOCK_READ, 0, 0, 512, 0, 4)), vec![(4, IO_ERR_BUF_GONE, CQE_F_REFUSED)], "a shared frame");
    assert!(block_seen().is_empty(), "a refused entry reached the request layer");
    assert!(run(id, phys, fixed_blk(OP_BLOCK_WRITE, 0, 0, 512, 0, 5)).is_empty(), "a write from a shared frame was refused");
    assert_eq!(block_seen(), vec![(1, true, 0, 512)]);
    io_ring_worker_pass();
    // SAFETY: `phys` is this test's live ring page, no other user (see `drain`).
    assert_eq!(unsafe { drain(phys) }, vec![(5, 512, CQE_F_QUEUED)]);
    assert!(io_ring_destroy(id));
}
