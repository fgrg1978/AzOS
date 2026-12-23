// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;

/// **Ring 3 owns `sq_head` and the kernel does not read it.** A head written backwards replays
/// nothing; a head written forwards, with one new entry published, runs that entry and no
/// more. The kernel republishes its own head after each pass.
///
/// **Canaries.** Read `sq_head` from the page at the top of `run_pass`: the rewound head replays
/// the three entries, the advanced one runs thirty-two.
#[test]
fn sq_head_rewrites_are_ignored() {
    let (_g, id, phys) = setup_unpriv();
    let ring = phys as *mut IoRing;
    // SAFETY: `phys` and `ring` are this test's live ring page; every access is by the test thread,
    // between passes.
    unsafe {
        queue_calls(phys, 3);
        assert_eq!(io_ring_submit(id), 3);
        assert_eq!(CALLS.load(AOrd::SeqCst), 3);

        (*ring).cq_head.store(3, Ordering::Release);
        (*ring).sq_head.store(0, Ordering::Release);
        assert_eq!(io_ring_submit(id), 0, "a head rewound by ring 3 replayed entries");
        assert_eq!(CALLS.load(AOrd::SeqCst), 3);
        assert_eq!((*ring).sq_head.load(Ordering::Acquire), 3, "the kernel's head was not published back");

        (*ring).sq_head.store(100, Ordering::Release);
        queue_calls(phys, 1);
        assert_eq!(io_ring_submit(id), 1, "a head advanced by ring 3 moved the window of entries run");
        assert_eq!(CALLS.load(AOrd::SeqCst), 4);
        assert_eq!((*ring).sq_head.load(Ordering::Acquire), 4);
    }
}
