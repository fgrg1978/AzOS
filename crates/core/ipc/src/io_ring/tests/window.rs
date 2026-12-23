// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;

/// The bytes loaded from windows while `f` runs.
fn loaded(f: impl FnOnce()) -> usize {
    let before = LOADED.load(AOrd::SeqCst);
    f();
    LOADED.load(AOrd::SeqCst) - before
}

/// **An entry reads each byte ring 3 gave it once.** A second read of a byte already checked could
/// answer something else.
///
/// **Canary** `ioring-window-double-copy-canary`: every count doubles.
#[test]
fn entry_bytes_load_once() {
    use azos_abi::net::{ConnectReq, SockAddr, CONNECT_REQ_LEN};
    let (_g, id, phys) = setup_unpriv();
    grant_dev(OWNER, azos_devif::key::BLOCK, 1, CapPerms::RW);
    CONNECTED.store(0, AOrd::SeqCst);
    NOW_NS.store(100, AOrd::SeqCst);
    // SAFETY: `phys` is this test's live ring page; every access is by the test thread, between passes.
    let run = |e: SqEntry| unsafe {
        queue(phys, e);
        submit_settled(id);
        let ring = phys as *mut IoRing;
        (*ring).cq_head.store((*ring).cq_tail.load(Ordering::Acquire), Ordering::Release);
    };
    assert_eq!(loaded(|| run(sqe(OP_NET_SEND, 0x11, 3, 1000, 0, 0))), 1000, "a send");
    assert_eq!(loaded(|| run(sqe(OP_CALL, 0, 0, 4, 0, 0))), 32, "the four words of a call, not its window");
    assert_eq!(loaded(|| run(sqe(OP_FILE_WRITE, 0x12, 64, 100, 0, 0))), 108, "a file write and its place word");
    assert_eq!(loaded(|| run(sqe(OP_BLOCK_WRITE, 1, 0, 512, 0, 0))), 512, "a block write");
    let req = ConnectReq::new(SockAddr::v4([127, 0, 0, 1], 7), 300).to_bytes();
    // SAFETY: as above.
    unsafe { (&mut (*(phys as *mut IoRing)).data_buf)[64..64 + CONNECT_REQ_LEN].copy_from_slice(&req) };
    assert_eq!(loaded(|| run(sqe(OP_NET_CONNECT, 0x77, 64, CONNECT_REQ_LEN as u32, 0, 0))), CONNECT_REQ_LEN, "a connect");
}

/// **Another hart rewriting the window never shows half a word.** The writer flips every word
/// between all zeros and all ones while the reader copies.
///
/// **Canary.** Load byte by byte in `SharedWindow::load`: a word comes out half written.
#[test]
fn raced_words_are_never_torn() {
    let _g = crate::harness::serial();
    const WORDS: usize = 64;
    let shared: Vec<AtomicUsize> = (0..WORDS).map(|_| AtomicUsize::new(0)).collect();
    let stop = AtomicBool::new(false);
    let mut torn = 0;
    std::thread::scope(|s| {
        s.spawn(|| {
            let mut v = 0usize;
            while !stop.load(AOrd::Relaxed) {
                v = !v;
                shared.iter().for_each(|w| w.store(v, AOrd::Relaxed));
            }
        });
        const W: usize = core::mem::size_of::<usize>();
        // SAFETY: `shared` outlives the scope and is only reached through atomics.
        let win = unsafe { SharedWindow::new(shared.as_ptr().cast_mut().cast(), WORDS * W) };
        for _ in 0..50_000 {
            let mut got = [0u8; WORDS * W];
            win.copy_out(&mut got);
            torn += got.chunks_exact(W).filter(|w| w.iter().any(|b| *b != w[0])).count();
        }
        stop.store(true, AOrd::Relaxed);
    });
    assert_eq!(torn, 0, "a word came out half written");
}

/// **A `cq_head` ring 3 moves past the tail makes no room.** The queue reads as full: nothing runs
/// and no completion is written.
///
/// **Canary.** Compare the occupancy as a signed number in `run_pass`: the entry runs.
#[test]
fn cq_head_past_tail_stops() {
    let (_g, id, phys) = setup_unpriv();
    let ring = phys as *mut IoRing;
    // SAFETY: `phys` and `ring` are this test's live ring page; every access is by the test thread,
    // between passes.
    unsafe {
        for ahead in [1u32, RING_CQ_SIZE as u32, 1 << 31] {
            (*ring).cq_head.store(ahead, Ordering::Release);
            if ahead == 1 {
                queue_calls(phys, 1);
            }
            assert_eq!(io_ring_submit(id), IO_ERR_CQ_FULL, "cq_head {ahead} past the tail");
            assert_eq!(CALLS.load(AOrd::SeqCst), 0);
            assert_eq!((*ring).cq_tail.load(Ordering::Acquire), 0);
        }
        (*ring).cq_head.store(0, Ordering::Release);
        assert_eq!(io_ring_submit(id), 1, "the entry runs once the head is honest");
    }
}
